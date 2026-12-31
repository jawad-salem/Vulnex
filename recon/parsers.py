"""
Parsers for recon tool outputs.
Each parser returns a list of dicts suitable for creating DiscoveredHost records.
"""
import gzip
import io
# Use defusedxml to protect against XXE, billion laughs, and quadratic blowup attacks
import defusedxml.ElementTree as ET

MAX_UNPACKED = 50 * 1024 * 1024


def parse_nmap_xml_to_hosts(content: bytes) -> list[dict]:
    """Parse Nmap XML output into discovered host records with ports."""
    # Handle gzipped files
    if content[:2] == b'\x1f\x8b':
        # A tiny gzip file can unpack to gigabytes, so stop at a limit.
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as archive:
            content = archive.read(MAX_UNPACKED + 1)
        if len(content) > MAX_UNPACKED:
            raise ValueError('The unpacked file is larger than 50 MB.')

    # Strip any BOM variants
    for bom in (b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff', b'\x00'):
        if content.startswith(bom):
            content = content[len(bom):]

    # Decode to string
    text = content.decode('utf-8', errors='ignore')

    # Strip null bytes (common with some nmap outputs)
    text = text.replace('\x00', '')

    # Find the actual XML start
    for marker in ('<?xml', '<nmaprun', '<!DOCTYPE'):
        pos = text.find(marker)
        if pos >= 0:
            text = text[pos:]
            break

    if not text.strip():
        raise ValueError('File appears to be empty or not valid Nmap XML.')

    root = ET.fromstring(text)

    hosts = []
    for host_el in root.findall('.//host'):
        # Skip hosts that are down
        status_el = host_el.find('status')
        if status_el is not None and status_el.get('state') != 'up':
            continue

        # Local scans list the MAC address too, sometimes first.
        addr_el = next((el for el in host_el.findall('address') if el.get('addrtype', 'ipv4') != 'mac'), None)
        if addr_el is None:
            continue
        ip = addr_el.get('addr', '')

        hostname = ''
        hostname_el = host_el.find('hostnames/hostname')
        if hostname_el is not None:
            hostname = hostname_el.get('name', '')

        # Parse open ports
        ports = []
        for port_el in host_el.findall('.//port'):
            state_el = port_el.find('state')
            if state_el is None or state_el.get('state') != 'open':
                continue

            service_el = port_el.find('service')
            port_info = {
                'port': int(port_el.get('portid', 0)),
                'protocol': port_el.get('protocol', 'tcp'),
                'state': 'open',
                'service': service_el.get('name', 'unknown') if service_el is not None else 'unknown',
            }
            if service_el is not None:
                product = service_el.get('product', '')
                version = service_el.get('version', '')
                if product:
                    port_info['product'] = f"{product} {version}".strip()
            ports.append(port_info)

        hosts.append({
            'hostname': hostname or ip,
            'ip': ip,
            'ports': ports,
        })

    return hosts
