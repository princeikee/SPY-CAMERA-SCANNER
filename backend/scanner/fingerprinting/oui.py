"""MAC address handling and OUI vendor lookup.

The original code had a single dict named CAMERA_VENDORS that actually mixed
camera makers with Apple, VMware, VirtualBox and TP-Link, so every entry in it
counted as camera evidence. Vendors are now categorised, and only the camera
category contributes to camera confidence.

This is a deliberately small curated table, not a full IEEE registry: it
covers the vendors a home/office LAN scan actually runs into. Unknown OUIs
report as unknown rather than guessing.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Dict, NamedTuple, Optional


class VendorCategory(str, Enum):
    CAMERA = "camera"
    NETWORK = "network"
    VIRTUAL = "virtual"
    COMPUTER = "computer"
    PHONE = "phone"
    PRINTER = "printer"
    NAS = "nas"
    IOT = "iot"
    UNKNOWN = "unknown"


class VendorInfo(NamedTuple):
    name: str
    category: VendorCategory


# Surveillance-equipment manufacturers. Only these add camera confidence.
_CAMERA_OUIS = {
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "B8:A4:4F": "Axis Communications",
    "00:0F:7C": "ACTi",
    "00:1A:07": "Arecont Vision",
    "B4:A3:82": "Hikvision",
    "44:47:CC": "Hikvision",
    "C0:56:E3": "Hikvision",
    "54:C4:15": "Hikvision",
    "BC:AD:28": "Hikvision",
    "4C:BD:8F": "Hikvision",
    "A4:14:37": "Dahua",
    "3C:EF:8C": "Dahua",
    "E0:50:8B": "Dahua",
    "00:62:6E": "Dahua",
    "90:02:A9": "Dahua",
    "7C:DD:90": "Reolink",
    "EC:71:DB": "Reolink",
    "00:18:AE": "TVT",
    "DC:B5:0D": "Amcrest",
    "9C:8E:CD": "Amcrest",
    "40:9B:CD": "Foscam",
    "C4:D6:55": "Foscam",
    "AC:CF:23": "Wansview",
    "00:80:F0": "Panasonic",
    "00:0C:CC": "Vivotek",
    "00:02:D1": "Vivotek",
    "00:1C:27": "Mobotix",
    "00:11:5F": "Uniview",
    "48:EA:63": "Uniview",
    "68:D4:82": "Ubiquiti (UniFi Protect)",
    "F0:9F:C2": "Ubiquiti",
    "50:02:91": "Wyze",
    "2C:AA:8E": "Wyze",
    "44:65:0D": "Ring",
    "34:D2:70": "Ring",
    "18:B4:30": "Nest",
    "64:16:66": "Nest",
    "70:EE:50": "Netatmo",
    "B0:C5:54": "D-Link (camera range)",
    "00:1B:C5": "Swann",
    "00:26:E8": "Lorex",
}

_NETWORK_OUIS = {
    "00:12:43": "Cisco", "00:1B:0D": "Cisco", "00:0E:38": "Cisco",
    "78:A5:04": "TP-Link", "50:C7:BF": "TP-Link", "F4:F2:6D": "TP-Link",
    "AC:84:C6": "TP-Link", "00:1E:58": "D-Link", "28:10:7B": "D-Link",
    "00:50:C2": "TRENDnet", "00:14:BF": "Linksys", "C0:C1:C0": "Cisco-Linksys",
    "00:24:B2": "Netgear", "A0:40:A0": "Netgear", "9C:3D:CF": "Netgear",
    "00:1D:7E": "Cisco-Linksys", "E0:63:DA": "Ubiquiti", "24:5A:4C": "Ubiquiti",
    "00:15:6D": "Ubiquiti", "B4:FB:E4": "Ubiquiti", "00:0E:8E": "SparkLAN",
    "2C:30:33": "Netgear", "44:94:FC": "Netgear", "00:26:F2": "Netgear",
    "00:1F:33": "Netgear", "0C:80:63": "TP-Link", "30:B5:C2": "TP-Link",
    "00:04:A5": "Barco",
}

_VIRTUAL_OUIS = {
    "00:0C:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware",
    "00:1C:14": "VMware", "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "Oracle VirtualBox", "0A:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM", "00:16:3E": "Xen",
}

_COMPUTER_OUIS = {
    "00:1C:B3": "Apple", "AC:BC:32": "Apple", "F0:18:98": "Apple",
    "3C:07:54": "Apple", "A4:5E:60": "Apple", "00:E0:4C": "Realtek",
    "00:1A:A0": "Dell", "18:03:73": "Dell", "B8:2A:72": "Dell",
    "00:21:5A": "Hewlett-Packard", "3C:D9:2B": "Hewlett-Packard",
    "00:23:24": "Giga-Byte", "1C:1B:0D": "Giga-Byte",
    "00:1D:72": "Wistron", "00:24:81": "Hewlett-Packard",
    "D8:CB:8A": "Micro-Star", "4C:CC:6A": "Micro-Star",
    "00:09:18": "Samsung",
}

_PHONE_OUIS = {
    "5C:F9:38": "Apple (mobile)", "68:AB:1E": "Apple (mobile)",
    "00:26:BB": "Apple (mobile)", "D0:25:98": "Apple (mobile)",
    "34:AA:8B": "Samsung Mobile", "8C:77:12": "Samsung Mobile",
    "50:32:37": "Samsung Mobile", "A0:82:1F": "Samsung Mobile",
    "F8:E6:1A": "Samsung Mobile", "10:D5:42": "Samsung Mobile",
    "00:9A:CD": "Huawei", "48:AD:08": "Huawei", "00:EC:0A": "Xiaomi",
    "64:CC:2E": "Xiaomi", "F8:A4:5F": "Xiaomi",
}

_PRINTER_OUIS = {
    "00:00:48": "Seiko Epson", "00:26:AB": "Seiko Epson",
    "9C:93:4E": "Xerox", "00:00:AA": "Xerox",
    "00:80:77": "Brother", "00:1B:A9": "Brother",
    "00:21:5D": "Canon", "00:1E:8F": "Canon",
    "00:17:C8": "Kyocera", "00:15:99": "Samsung Printer",
}

_NAS_OUIS = {
    "00:11:32": "Synology", "00:1B:4F": "Synology",
    "24:5E:BE": "QNAP", "00:08:9B": "QNAP",
    "00:14:EE": "Western Digital", "00:90:A9": "Western Digital",
    "00:D0:B8": "iomega",
}

_IOT_OUIS = {
    "B8:27:EB": "Raspberry Pi Foundation", "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading", "18:FE:34": "Espressif",
    "24:0A:C4": "Espressif", "3C:71:BF": "Espressif", "84:F3:EB": "Espressif",
    "EC:FA:BC": "Espressif", "A0:20:A6": "Espressif",
    "44:61:32": "ecobee", "B0:4A:39": "Belkin/Wemo", "EC:1A:59": "Belkin/Wemo",
    "00:17:88": "Philips Hue", "00:1A:22": "eQ-3",
    "44:07:0B": "Google/Nest", "F4:F5:D8": "Google",
    "74:C2:46": "Amazon", "FC:65:DE": "Amazon", "68:37:E9": "Amazon",
}


def _build_table() -> Dict[str, VendorInfo]:
    table: Dict[str, VendorInfo] = {}
    for source, category in (
        (_CAMERA_OUIS, VendorCategory.CAMERA),
        (_NETWORK_OUIS, VendorCategory.NETWORK),
        (_VIRTUAL_OUIS, VendorCategory.VIRTUAL),
        (_COMPUTER_OUIS, VendorCategory.COMPUTER),
        (_PHONE_OUIS, VendorCategory.PHONE),
        (_PRINTER_OUIS, VendorCategory.PRINTER),
        (_NAS_OUIS, VendorCategory.NAS),
        (_IOT_OUIS, VendorCategory.IOT),
    ):
        for prefix, name in source.items():
            table[prefix.strip().upper()] = VendorInfo(name, category)
    return table


OUI_TABLE = _build_table()

# Vendor names that indicate surveillance gear when they turn up in a banner,
# HTTP title or ONVIF scope rather than in the MAC table.
CAMERA_VENDOR_KEYWORDS = {
    "hikvision", "dahua", "reolink", "amcrest", "foscam", "axis",
    "wansview", "acti", "arecont", "vivotek", "mobotix", "uniview",
    "swann", "lorex", "annke", "tp-link tapo", "ezviz", "imou",
    "sricam", "yi camera", "wyze", "ubnt", "unifi protect", "onvif",
    "netcam", "ipcam", "ip camera", "webcam", "nvr", "dvr", "xmeye",
    "goahead", "hipcam", "vstarcam", "geovision", "avtech", "milesight",
}

_MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """Canonicalise a MAC to uppercase colon-separated form."""
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(cleaned) != 12:
        return None
    upper = cleaned.upper()
    return ":".join(upper[i:i + 2] for i in range(0, 12, 2))


def is_valid_mac(mac: Optional[str]) -> bool:
    return bool(mac and _MAC_RE.match(mac))


def is_randomized_mac(mac: Optional[str]) -> bool:
    """Detect a locally-administered (randomised) MAC.

    Bit 1 of the first octet is the local bit. Modern phones randomise their
    MAC per network, so these addresses carry no vendor information and must
    not be looked up in the OUI table.
    """
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    try:
        first_octet = int(normalized[:2], 16)
    except ValueError:
        return False
    return bool(first_octet & 0b10)


def lookup(mac: Optional[str]) -> Optional[VendorInfo]:
    """Look up a MAC's vendor, or None when it cannot be determined."""
    normalized = normalize_mac(mac)
    if not normalized or is_randomized_mac(normalized):
        return None
    return OUI_TABLE.get(normalized[:8])


def vendor_name(mac: Optional[str]) -> Optional[str]:
    info = lookup(mac)
    return info.name if info else None


def vendor_category(mac: Optional[str]) -> VendorCategory:
    info = lookup(mac)
    return info.category if info else VendorCategory.UNKNOWN


def text_mentions_camera_vendor(*values: Optional[str]) -> Optional[str]:
    """Return the first camera-vendor keyword found in the given text.

    Used on HTTP titles, server headers, RTSP realms and ONVIF scopes.
    """
    haystack = " ".join(value.lower() for value in values if value)
    if not haystack:
        return None
    for keyword in CAMERA_VENDOR_KEYWORDS:
        if keyword in haystack:
            return keyword
    return None
