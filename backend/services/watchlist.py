import threading

_lk = threading.Lock()
_pins = set()
_suppress = set()


def _norm_ip(ip):
    if not ip:
        return ""
    return str(ip).strip()


def pin(ip):
    v = _norm_ip(ip)
    if not v:
        return False
    with _lk:
        _pins.add(v)
    return True


def unpin(ip):
    v = _norm_ip(ip)
    with _lk:
        if v in _pins:
            _pins.remove(v)
            return True
    return False


def suppress(ip):
    v = _norm_ip(ip)
    if not v:
        return False
    with _lk:
        _suppress.add(v)
    return True


def unsuppress(ip):
    v = _norm_ip(ip)
    with _lk:
        if v in _suppress:
            _suppress.remove(v)
            return True
    return False


def is_pinned(ip):
    v = _norm_ip(ip)
    with _lk:
        return v in _pins


def is_suppressed(ip):
    v = _norm_ip(ip)
    with _lk:
        return v in _suppress


def get_all():
    with _lk:
        return {
            "pinned": sorted(_pins),
            "suppressed": sorted(_suppress),
        }
