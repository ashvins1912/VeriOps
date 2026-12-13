"""Crypto configuration review leads; no PQC readiness certification."""
import ast
import re
def evaluate_crypto(source,tree,emit):
    patterns=[
        (r"\b(?:hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\(['\"](?:MD5|SHA-1)['\"]|createHash\(['\"](?:md5|sha1)['\"])", "Legacy hash used; review security purpose and migrate security-sensitive use."),
        (r"\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)\b","TLS certificate verification disabled."),
        (r"\b(?:AES/ECB|MODE_ECB|DES/ECB|RC4)\b","Legacy cipher or ECB mode; review approved cryptographic configuration."),
        (r"\b(?:key_size|modulusLength)\s*[:=]\s*(?:512|768|1024|1536)\b","Recognized weak asymmetric key size; review modern key requirements.")]
    for pattern,description in patterns:
        for m in re.finditer(pattern,source,re.I):
            emit(source.count("\n",0,m.start())+1,description,m[0])
