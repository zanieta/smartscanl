"""SHA-384 of exact tagged dist files from https://github.com/twbs/bootstrap.

Column order: dist/css/bootstrap.min.css, dist/js/bootstrap.min.js,
dist/js/bootstrap.bundle.min.js. No runtime downloads or script evaluation.
"""
from base64 import b64encode
from hashlib import sha384
import re

FILES = ("bootstrap.min.css", "bootstrap.min.js", "bootstrap.bundle.min.js")
RELEASES = {
    "4.0.0-beta": ("/Y6pD6FV/Vv2HJnA6t+vslU6fwYXjCFtcEpHbNJ0lyAFsXTsjBbfaDjzALeQsN6M","h0AbiXch4ZDo7tp9hKZ4TsHbi047NrKGLO3SEJAg45jXxnGIfYzk4Si90RDIqNm1",None),
    "4.0.0-beta.2": ("PsH8R72JQ3SOdhVi3uxftmaW6Vc51MKb0q5P2rRUpPvrszuE4W1povHYgTpBfshb","alpBpkh1PFOepccYVYDB4do5UnbKysX5WZXm3XxPqe5iKTfUKjNkCk9SaVuEZflJ","3ziFidFTgxJXHMDttyPJKDuTlmxJlwbSkojudK/CkRqKDOmeSbN6KLrGdrBQnT2n"),
    "4.0.0-beta.3": ("Zug+QiDoJOrZ5t4lssLdxGhVrurbmBWopoEl+M6BdEfwnCJZtKxi1KgxUyJq13dy","a5N7Y/aK3qNeh15eJKGWxsqtnX/wWdSZSKp+81YjTmS15nvnvxKHuzaWwXHDli+4","VspmFJ2uqRrKr3en+IG0cIq1Cl/v/PHneDw6SQZYgrcr8ZZmZoQ3zhuGfMnSR/F2"),
    "4.0.0": ("Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm","JZR6Spejh4U02d8jOt6vLEHfe/JQGiRRSQQxSfFWpi1MquVdAyjUar5+76PVCmYl","feJI7QwhOS+hwpX2zkaeJQjeiwlhOP+SdQDqhgvvo1DsjtiSQByFdThsxO669S2D"),
    "4.6.2": ("xOolHFLEh07PJGoPkLv1IbcEPTNtaed2xpHsD9ESMhqIYd0nLMwNLD69Npy4HI+N","+sLIOodYLS7CIrQpBjl+C7nPvqq+FbNUBDunl/OZv93DB7Ln/533i8e/mZXLi/P+","Fy6S3B9q64WdZWQUiU+q4/2Lc9npb8tCaSX9FK7E8HnRr0Jz8D6OP9dO5Vg3Q9ct"),
    "5.3.3": ("QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH","0pUGZvbkm6XF6gxjEnlmuGrJXVbNuzT9qBBavbLwCsOGabYfZo0T0to5eqruptLy","YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz"),
}
CATALOG = {"sha384-"+digest:(version,file) for version, hashes in RELEASES.items()
           for file,digest in zip(FILES,hashes) if digest}


def declared_version(integrity, filename):
    # Multiple alternatives or mixed algorithms do not establish one release.
    if not isinstance(integrity,str) or len(integrity)>100:
        return None
    match=CATALOG.get(integrity.strip())
    return match[0] if match and filename==match[1] else None


def identify_bytes(content):
    return CATALOG.get("sha384-"+b64encode(sha384(content).digest()).decode("ascii"))


def license_version(content):
    """Only recognize a leading license comment, never execute or echo file input."""
    match=re.match(rb"(?:\xef\xbb\xbf)?\s*/\*!?\s*\*?\s*Bootstrap\s+v"
                   rb"(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-(?:alpha|beta|rc)(?:\.\d{1,3})?)?)"
                   rb"(?=[\s(*/])",content[:512])
    return match[1].decode("ascii") if match else None
