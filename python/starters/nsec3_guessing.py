import base64
import hashlib


def wire_name(name: str) -> bytes:
    """Turn a full name into DNS wire form: each label with its length in front, then a zero byte."""
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))


def hash_text(digest: bytes) -> str:
    """Write a 20-byte SHA-1 result as text, the way the zone publishes it."""
    return base64.b32hexencode(digest).decode("ascii").lower()


def make_answer(labels, zone: str) -> bytes:
    """Sort the labels, add the zone name to each one, and put one full name on each line."""
    return "\n".join(f"{label}.{zone}" for label in sorted(set(labels))).encode("ascii")


def recover(oracle) -> bytes:
    info = oracle.info()
    zone, salt, iterations = info["zone"], info["salt"], info["iterations"]
    hashes, candidates = info["hashes"], info["candidates"]
    print("zone:", zone, "| salt:", salt.hex(), "| extra iterations:", iterations)
    print(len(hashes), "published hashes, the first one is", hashes[0])
    print(len(candidates), "candidates, the first three are", candidates[:3])

    # How the zone hashes a name:
    #   at first:              SHA-1 of (the name in wire form + the salt)
    #   every extra iteration: SHA-1 of (the last result + the salt)

    # TODO: find out which candidates are names in this zone.
    # For now this returns "www" without checking it, so it wins no game.
    return make_answer(["www"], zone)
