import base64
import hashlib


def wire_name(name: str) -> bytes:
    # "www.demo.example." becomes: 3 www, 4 demo, 7 example, 0.
    # The empty part after the last dot gives the final zero byte.
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))


def hash_text(digest: bytes) -> str:
    return base64.b32hexencode(digest).decode("ascii").lower()


def nsec3_hash(name: str, salt: bytes, iterations: int) -> str:
    digest = hashlib.sha1(wire_name(name) + salt).digest()
    # Every extra iteration hashes the last result together with the salt again.
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return hash_text(digest)


def make_answer(labels, zone: str) -> bytes:
    return "\n".join(f"{label}.{zone}" for label in sorted(set(labels))).encode("ascii")


def recover(oracle) -> bytes:
    info = oracle.info()
    zone, salt, iterations = info["zone"], info["salt"], info["iterations"]
    published = set(info["hashes"])

    # The zone gives everybody the salt and the number of extra iterations, so anyone can
    # hash a name in the same way. Hash every candidate, and keep each one whose hash the
    # zone published.
    found = []
    for label in info["candidates"]:
        if nsec3_hash(f"{label}.{zone}", salt, iterations) in published:
            found.append(label)

    # One of the published hashes belongs to the zone's own name, which is not a secret.
    print(len(found), "of", len(published) - 1, "names recovered")
    return make_answer(found, zone)
