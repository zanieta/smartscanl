"""Explicit device audit. No credential guessing, redirects, or TLS bypass."""
import ipaddress
import os
import re
import time

import requests
from bs4 import BeautifulSoup
from scanner.discovery import approved_networks


def validate_target(target: str) -> str:
    if os.getenv('NETWORK_DISCOVERY_ENABLED', '0') != '1':
        raise ValueError('Discovery is disabled.')
    ip = ipaddress.IPv4Address(target)
    networks = approved_networks(os.getenv('NETWORK_DISCOVERY_CIDRS', ''))
    if not any(ip in n for n in networks):
        raise ValueError('Device must be inside the approved network ranges.')
    return str(ip)


def read_page(target: str, path: str = '/') -> tuple[int, str, str]:
    # Literal IP only, HTTPS only, no environment proxies/netrc, no redirects.
    started = time.monotonic()
    with requests.Session() as session:
        session.trust_env = False
        with session.get(f'https://{target}{path}', allow_redirects=False,
                         verify=os.getenv('DEVICE_AUDIT_CA_BUNDLE') or True,
                         timeout=(3, 2), stream=True) as response:
            data = bytearray()
            for chunk in response.iter_content(1024):
                data.extend(chunk)
                if len(data) > 65_536 or time.monotonic() - started > 10:
                    raise ValueError('Device response exceeds audit limits.')
            return response.status_code, data.decode('utf-8', errors='replace'), response.headers.get('WWW-Authenticate', '')[:500]


def extract_identity(html: str) -> dict:
    """Only explicit labeled fields, never title guesses or server versions."""
    soup = BeautifulSoup(html, 'html.parser')
    for node in soup(['script', 'style', 'noscript']):
        node.decompose()
    labels = {'manufacturer': {'manufacturer', 'device manufacturer'},
              'device_type': {'device type'},
              'model': {'model', 'model name', 'device model', 'model number'},
              'firmware': {'firmware', 'firmware version'}}
    values = {key: set() for key in labels}
    for field, names in labels.items():
        for node in soup.find_all(['meta', 'dt', 'th', 'td']):
            if node.name == 'meta':
                label = str(node.get('name', '')).strip().lower()
                value = str(node.get('content', '')).strip()
            else:
                label = node.get_text(' ', strip=True).strip(': ').lower()
                sibling = node.find_next_sibling(['dd', 'td'])
                value = sibling.get_text(' ', strip=True) if sibling else ''
            if label in names and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,99}', value):
                values[field].add(value)
    result = {key: next(iter(items)) if len(items) == 1 else 'Unknown' for key, items in values.items()}
    result['evidence'] = {key: ('Explicit field on HTTPS page; device-reported, not independently verified.'
                               if len(items) == 1 else 'Conflicting or unavailable explicit fields.')
                          for key, items in values.items()}
    return result


def identify(target: str, profile=None) -> dict:
    code, html, _ = read_page(target, profile.path if profile else '/')
    if code != 200:
        return {'status': 'unavailable', 'model': 'Unknown', 'firmware': 'Unknown'}
    if profile:
        from scanner.identity_profiles import extract
        return extract(html, profile)
    return {'status': 'observed', **extract_identity(html), 'source': '/',
            'confidence': 'Device-reported; not independently verified'}
