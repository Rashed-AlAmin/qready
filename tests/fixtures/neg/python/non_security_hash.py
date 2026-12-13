import hashlib


def etag_for(body):
    return hashlib.md5(body, usedforsecurity=False).hexdigest()




def cache_key(url):
    return hashlib.md5(url.encode()).hexdigest()




def git_object_id(blob):
    return hashlib.sha1(b"blob %d\0" % len(blob) + blob).hexdigest()




def file_checksum(path):
    with open(path, "rb") as fh:
        return hashlib.md5(fh.read()).hexdigest()
