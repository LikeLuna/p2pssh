"""Encrypted file transfer with delivery confirmation.

Every message below is one encrypted record of the secure session.

    sender   -> receiver   offer    {"type":"file","filename","size","sha256"}
    receiver -> sender     accept   {"type":"accept"}
                       or  reject   {"type":"reject","reason"}
    sender   -> receiver   the file bytes, in chunks
    receiver -> sender     ack      {"type":"ack","status":"ok","sha256","saved_as"}
                       or  nack     {"type":"nack","reason"}

send_file() returns only after the receiver has verified the SHA-256 and saved
the file, so "sent" really means "delivered and verified".
"""

import asyncio
import hashlib
import inspect
import json
import os
import tempfile

from pathlib import Path, PureWindowsPath


# Maximum encrypted record size: 16 KB.
# Record overhead = 8-byte sequence number + 16-byte GCM tag.
MAX_RECORD_SIZE = 16 * 1024
RECORD_OVERHEAD = 8 + 16
CHUNK_SIZE = MAX_RECORD_SIZE - RECORD_OVERHEAD

# Maximum file size = 100 MiB.
MAX_FILE_SIZE = 100 * 1024 * 1024

# Seconds the sender waits for each answer from the receiver
# (first the accept/reject decision, then the final confirmation).
ACK_TIMEOUT = 60

# Highest number tried in "name (N).ext" when a file name is already taken.
MAX_NAME_ATTEMPTS = 1000


class FileTransferError(Exception):
    """Raised when a file transfer is invalid or incomplete."""


def _validate_filename(filename):
    """Reject unsafe or platform-specific filenames."""

    if (
        not isinstance(filename, str)
        or not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
        or ":" in filename
        or filename.endswith((" ", "."))
        or PureWindowsPath(filename).name != filename
        or any(ord(char) < 32 for char in filename)
    ):
        raise FileTransferError("Unsafe filename")

    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }

    if filename.split(".")[0].upper() in reserved:
        raise FileTransferError("Reserved filename")

    return filename


# ----------------------------------------------------------------- helpers


def _clean(text, limit=100):
    """Make peer-supplied text safe to print (no control characters)."""
    if not isinstance(text, str):
        return "no reason given"
    return "".join(ch for ch in text if ch.isprintable())[:limit] or "no reason given"


async def _send_json(session, message):
    await session.send(json.dumps(message).encode("utf-8"))


async def _recv_json(session, timeout):
    """Receive one JSON control message (accept / reject / ack / nack)."""
    try:
        raw = await asyncio.wait_for(session.recv(), timeout)
    except asyncio.TimeoutError as exc:
        raise FileTransferError("Timed out waiting for the receiver") from exc
    except Exception as exc:
        raise FileTransferError(
            "Connection lost while waiting for the receiver"
        ) from exc

    if not isinstance(raw, bytes):
        raise FileTransferError("Invalid reply from receiver")

    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FileTransferError("Invalid reply from receiver") from exc

    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise FileTransferError("Invalid reply from receiver")

    return message


async def _abort(session, kind, reason):
    """Best effort: tell the peer why we are stopping, then close."""
    try:
        await _send_json(session, {"type": kind, "reason": reason})
    except Exception:
        pass
    await session.close()


def _parse_offer(raw):
    """Validate the sender's offer. Returns (filename, size, sha256)."""
    if not isinstance(raw, bytes):
        raise FileTransferError("Invalid metadata frame")

    try:
        metadata = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FileTransferError("Invalid file metadata") from exc

    if not isinstance(metadata, dict) or metadata.get("type") != "file":
        raise FileTransferError("Unexpected message type")

    filename = _validate_filename(metadata.get("filename"))

    size = metadata.get("size")
    expected_hash = metadata.get("sha256")

    if type(size) is not int or not 0 <= size <= MAX_FILE_SIZE:
        raise FileTransferError("Invalid file size")

    if (
        not isinstance(expected_hash, str)
        or len(expected_hash) != 64
        or any(char not in "0123456789abcdef" for char in expected_hash)
    ):
        raise FileTransferError("Invalid SHA-256 hash")

    return filename, size, expected_hash


def _numbered_name(filename, attempt):
    """'report.pdf' -> 'report (1).pdf' for attempt 1, and so on."""
    if attempt == 0:
        return filename
    path = Path(filename)
    return f"{path.stem} ({attempt}){path.suffix}"


# ------------------------------------------------------------------ sender


async def send_file(session, file_path) -> dict:
    """Send a file and wait until the receiver confirms it was saved intact.

    Returns {"filename", "saved_as", "size", "sha256"}.
    Raises FileTransferError if the receiver rejects the file, reports a
    failure, confirms a different hash, does not answer, or disconnects.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(path)

    size = path.stat().st_size

    if size > MAX_FILE_SIZE:
        raise FileTransferError("File exceeds the 100 MiB limit")

    filename = _validate_filename(path.name)

    digest = hashlib.sha256()

    try:
        # Calculate SHA-256 before sending the offer.
        with path.open("rb") as source:
            while True:
                chunk = await asyncio.to_thread(source.read, CHUNK_SIZE)

                if not chunk:
                    break

                digest.update(chunk)

        digest_hex = digest.hexdigest()

        await _send_json(
            session,
            {
                "type": "file",
                "filename": filename,
                "size": size,
                "sha256": digest_hex,
            },
        )

        # 1) Wait for the receiver's decision.
        reply = await _recv_json(session, ACK_TIMEOUT)

        if reply["type"] == "reject":
            raise FileTransferError(
                f"Receiver rejected the file: {_clean(reply.get('reason'))}"
            )

        if reply["type"] != "accept":
            raise FileTransferError("Unexpected reply from receiver")

        # 2) Send the file contents in encrypted chunks.
        with path.open("rb") as source:
            while True:
                chunk = await asyncio.to_thread(source.read, CHUNK_SIZE)

                if not chunk:
                    break

                await session.send(chunk)

        # 3) Wait for the receiver to verify and save the file.
        reply = await _recv_json(session, ACK_TIMEOUT)

        if reply["type"] == "nack":
            raise FileTransferError(
                f"Receiver could not save the file: {_clean(reply.get('reason'))}"
            )

        if reply["type"] != "ack" or reply.get("status") != "ok":
            raise FileTransferError("Unexpected reply from receiver")

        if reply.get("sha256") != digest_hex:
            raise FileTransferError(
                "Receiver confirmed a different file (SHA-256 mismatch)"
            )

        return {
            "filename": filename,
            "saved_as": _clean(reply.get("saved_as"), 255),
            "size": size,
            "sha256": digest_hex,
        }

    except asyncio.CancelledError:
        await session.close()
        raise

    except FileTransferError:
        await session.close()
        raise

    except Exception as exc:
        await session.close()
        raise FileTransferError("File sending failed") from exc


# ---------------------------------------------------------------- receiver


async def receive_file(session, destination_dir, accept=None) -> Path:
    """Receive a file, verify SHA-256, save it without overwriting, then
    confirm to the sender.

    accept: optional function (or coroutine function) called with
    {"filename", "size", "sha256"}; return False to decline the transfer.
    A file whose name is already taken is saved as 'name (1).ext'.
    """

    try:
        raw_offer = await session.recv()

    except asyncio.CancelledError:
        await session.close()
        raise

    try:
        filename, size, expected_hash = _parse_offer(raw_offer)
    except FileTransferError as exc:
        await _abort(session, "reject", str(exc))
        raise

    if accept is not None:
        try:
            allowed = accept(
                {"filename": filename, "size": size, "sha256": expected_hash}
            )
            if inspect.isawaitable(allowed):
                allowed = await allowed
        except Exception:
            allowed = False

        if not allowed:
            await _abort(session, "reject", "Declined by receiver")
            raise FileTransferError("Transfer declined")

    destination = Path(destination_dir)

    try:
        destination.mkdir(parents=True, exist_ok=True)

        fd, temp_name = tempfile.mkstemp(
            prefix=".p2pssh-",
            suffix=".part",
            dir=destination,
        )

    except OSError as exc:
        await _abort(session, "reject", "Receiver could not create the file")
        raise FileTransferError("Could not create destination file") from exc

    temp_path = Path(temp_name)
    final_path = None

    digest = hashlib.sha256()
    remaining = size

    # Track only the file created by this transfer.
    created_final = False

    try:
        # Receive chunks into a temporary file.
        with os.fdopen(fd, "wb") as output:
            await _send_json(session, {"type": "accept"})

            while remaining > 0:
                chunk = await session.recv()

                if (
                    not isinstance(chunk, bytes)
                    or not chunk
                    or len(chunk) > CHUNK_SIZE
                    or len(chunk) > remaining
                ):
                    raise FileTransferError("Invalid file chunk size")

                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)

            output.flush()
            os.fsync(output.fileno())

        # Verify SHA-256 before creating the final file.
        if digest.hexdigest() != expected_hash:
            raise FileTransferError("SHA-256 mismatch; file rejected")

        # Exclusive creation never overwrites; a taken name gets a number.
        for attempt in range(MAX_NAME_ATTEMPTS):
            candidate = destination / _numbered_name(filename, attempt)

            try:
                target = candidate.open("xb")
            except FileExistsError:
                continue

            final_path = candidate
            created_final = True

            with target:
                with temp_path.open("rb") as source:
                    while True:
                        chunk = await asyncio.to_thread(source.read, CHUNK_SIZE)

                        if not chunk:
                            break

                        target.write(chunk)

            break
        else:
            raise FileTransferError("Too many files with this name")

    except asyncio.CancelledError:
        await session.close()

        if created_final and final_path is not None and final_path.exists():
            final_path.unlink()

        raise

    except Exception as exc:
        reason = str(exc) if isinstance(exc, FileTransferError) else "Receiver error"
        await _abort(session, "nack", reason)

        # Delete only the incomplete file created by this transfer.
        # Never delete a pre-existing destination file.
        if created_final and final_path is not None and final_path.exists():
            final_path.unlink()

        raise

    finally:
        # Always remove the temporary file.
        temp_path.unlink(missing_ok=True)

    # Saved and verified: confirm to the sender. If this send fails the file
    # is still safely on disk, so do not treat it as an error.
    try:
        await _send_json(
            session,
            {
                "type": "ack",
                "status": "ok",
                "sha256": expected_hash,
                "saved_as": final_path.name,
            },
        )
    except Exception:
        pass

    return final_path