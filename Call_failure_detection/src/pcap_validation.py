import struct

def pcap_magic_validation(file):
    """ PCAP / PCAPNG validation with magic_map"""

    file.seek(0)
    header = file.read(24)  # 24 bytes covers full PCAP header or enough for PCAPNG
    file.seek(0)
    
    if len(header) < 4:
        return False  # Too short
    
    magic_map = {
        b'\xa1\xb2\xc3\xd4': ('PCAP - Big Endian', '>'),
        b'\xd4\xc3\xb2\xa1': ('PCAP - Little Endian', '<'),
        b'\xa1\xb2\x3c\x4d': ('PCAP-NSEC - Big Endian (nanosecond resolution)', '>'),
        b'\x4d\x3c\xb2\xa1': ('PCAP-NSEC - Little Endian (nanosecond resolution)', '<'),
        b'\x0a\x0d\x0d\x0a': ('PCAPNG (PCAP Next Generation)', None),
    }
    
    magic_number = header[:4]
    
    # Check magic number
    if magic_number not in magic_map:
        return False  # Unknown format
    
    format_name, endian = magic_map[magic_number]
    
    if format_name.startswith('PCAPNG'):
        return True # Basic check
    
    if len(header) < 24:
        return False  # Incomplete header
    
    try:
        version_major, version_minor, thiszone, sigfigs, snaplen, linktype = struct.unpack(
            endian + 'HHIIII', header[4:24]
        )
    except struct.error:
        return False  # Invalid struct unpack
    
    if (version_major, version_minor) != (2, 4):
        return False
    if not (64 <= snaplen <= 262144):  # common snaplen range
        return False
    if not (0 <= linktype <= 300):  # reasonable linktype range
        return False
    
    return True
