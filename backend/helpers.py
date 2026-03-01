import random


def rand_ip():
    a = random.randint(1, 10)
    b = random.randint(1, 254)
    return f"192.168.{a}.{b}"


def rand_ext_ip():
    first = random.choice([10, 172, 203, 45, 89])
    rest = [random.randint(0, 255) for _ in range(2)]
    last = random.randint(1, 254)
    return f"{first}.{rest[0]}.{rest[1]}.{last}"


def clamp(val, lo=0, hi=100):
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def risk_label(score):
    from backend.config import RISK_LOW, RISK_MED
    if score <= RISK_LOW:
        return "LOW"
    elif score <= RISK_MED:
        return "MEDIUM"
    return "HIGH"
