import hashlib
import hmac
import struct


# =====================
# PBKDF2-HMAC-SHA512
# (MicroPython не имеет встроенного)
# =====================

def pbkdf2_hmac_sha512(password: bytes, salt: bytes, iterations: int, dklen: int) -> bytes:
    def hmac_sha512(key, msg):
        return hmac.new(key, msg, hashlib.sha512).digest()

    def prf(key, data):
        return hmac_sha512(key, data)

    result = b""
    block_num = 1
    while len(result) < dklen:
        u = prf(password, salt + struct.pack(">I", block_num))
        t = bytearray(u)
        for _ in range(iterations - 1):
            u = prf(password, u)
            for i in range(len(t)):
                t[i] ^= u[i]
        result += bytes(t)
        block_num += 1
    return result[:dklen]


# =====================
# KECCAK256
# =====================

def keccak256(data: bytes) -> bytes:
    RC = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    ROTC = [
        [0, 36,  3, 41, 18],
        [1, 44, 10, 45,  2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39,  8, 14],
    ]

    def rot64(x, n):
        return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF

    def keccak_f(state):
        for rc in RC:
            C = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rot64(C[(x + 1) % 5], 1) for x in range(5)]
            state = [[state[x][y] ^ D[x] for y in range(5)] for x in range(5)]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    B[y][(2 * x + 3 * y) % 5] = rot64(state[x][y], ROTC[x][y])
            state = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            state[0][0] ^= rc
        return state

    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % 136 != 0:
        msg.append(0x00)
    msg[-1] |= 0x80

    state = [[0] * 5 for _ in range(5)]
    for i in range(0, len(msg), 136):
        block = msg[i:i + 136]
        for j in range(17):
            x, y = j % 5, j // 5
            lane = int.from_bytes(block[j * 8:(j + 1) * 8], "little")
            state[x][y] ^= lane
        state = keccak_f(state)

    out = b""
    for y in range(5):
        for x in range(5):
            out += state[x][y].to_bytes(8, "little")
    return out[:32]


# =====================
# BIP39
# =====================

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    password = mnemonic.encode("utf-8")
    salt = ("mnemonic" + passphrase).encode("utf-8")
    return pbkdf2_hmac_sha512(password, salt, iterations=2048, dklen=64)


# =====================
# secp256k1
# =====================

P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def point_add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1[0] == P2[0]:
        if P1[1] != P2[1]: return None
        m = (3 * P1[0] * P1[0] * pow(2 * P1[1], P - 2, P)) % P
    else:
        m = ((P2[1] - P1[1]) * pow(P2[0] - P1[0], P - 2, P)) % P
    x = (m * m - P1[0] - P2[0]) % P
    y = (m * (P1[0] - x) - P1[1]) % P
    return (x, y)


def point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1: result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def compressed_pubkey(private_key: bytes) -> bytes:
    point = point_mul(int.from_bytes(private_key, "big"), (Gx, Gy))
    prefix = b"\x02" if point[1] % 2 == 0 else b"\x03"
    return prefix + point[0].to_bytes(32, "big")


def uncompressed_pubkey(private_key: bytes) -> bytes:
    point = point_mul(int.from_bytes(private_key, "big"), (Gx, Gy))
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


# =====================
# BIP32
# =====================

def derive_master_key(seed: bytes) -> tuple:
    h = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return h[:32], h[32:]


def derive_child_key(parent_key: bytes, parent_chain: bytes, index: int) -> tuple:
    if index >= 0x80000000:
        data = b"\x00" + parent_key + index.to_bytes(4, "big")
    else:
        data = compressed_pubkey(parent_key) + index.to_bytes(4, "big")
    h = hmac.new(parent_chain, data, hashlib.sha512).digest()
    child_key = ((int.from_bytes(h[:32], "big") + int.from_bytes(parent_key, "big")) % N).to_bytes(32, "big")
    return child_key, h[32:]


def derive_path(seed: bytes, path: str) -> tuple:
    key, chain = derive_master_key(seed)
    for part in path.split("/")[1:]:
        hardened = part.endswith("'")
        index = int(part[:-1]) if hardened else int(part)
        if hardened:
            index += 0x80000000
        key, chain = derive_child_key(key, chain, index)
    return key, chain


# =====================
# Base58
# =====================

def base58_encode(data: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    result = ""
    while n:
        n, rem = divmod(n, 58)
        result = alphabet[rem] + result
    for byte in data:
        if byte == 0:
            result = "1" + result
        else:
            break
    return result


# =====================
# BTC
# =====================

def btc_address(private_key: bytes) -> str:
    pub = compressed_pubkey(private_key)
    sha256 = hashlib.sha256(pub).digest()
    ripemd160 = hashlib.new("ripemd160", sha256).digest()
    payload = b"\x00" + ripemd160
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return base58_encode(payload + checksum)


def btc_wif(private_key: bytes) -> str:
    payload = b"\x80" + private_key + b"\x01"
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return base58_encode(payload + checksum)


# =====================
# ETH
# =====================

def eth_address(private_key: bytes) -> str:
    pub = uncompressed_pubkey(private_key)[1:]
    h = keccak256(pub)
    return "0x" + h[-20:].hex()


# =====================
# ed25519 (SOL)
# =====================

def _recover_x(y, sign, p):
    d = -121665 * pow(121666, p - 2, p) % p
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return 0
    x = pow(x2, (p + 3) // 8, p)
    if pow(x, 2, p) != x2 % p:
        x = x * pow(2, (p - 1) // 4, p) % p
    if x % 2 != sign:
        x = p - x
    return x


def _ed25519_point_add(P, Q):
    p = 2**255 - 19
    d = -121665 * pow(121666, p - 2, p) % p
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % p
    b = (y1 + x1) * (y2 + x2) % p
    c = 2 * t1 * t2 * d % p
    e_d = 2 * z1 * z2 % p
    e = b - a; f = e_d - c; g = e_d + c; h = b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def _ed25519_point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1:
            Q = _ed25519_point_add(Q, P)
        P = _ed25519_point_add(P, P)
        s >>= 1
    return Q


def sol_keys(private_key: bytes) -> tuple:
    p = 2**255 - 19
    h = hashlib.sha512(private_key).digest()
    a = int.from_bytes(h[:32], "little")
    a &= ~7
    a &= ~(128 << (8 * 31))
    a |= 64 << (8 * 31)

    By = 4 * pow(5, p - 2, p) % p
    Bx = _recover_x(By, 0, p)
    B = (Bx, By, 1, Bx * By % p)

    P = _ed25519_point_mul(a, B)
    x = P[0] * pow(P[2], p - 2, p) % p
    y = P[1] * pow(P[2], p - 2, p) % p

    pub = bytearray(y.to_bytes(32, "little"))
    pub[31] ^= (x & 1) << 7
    pub = bytes(pub)

    keypair = private_key + pub
    return base58_encode(keypair), base58_encode(pub)


# =====================
# КЛАВИАТУРА 3x4
# =====================
# Раскладка:
#  1 2 3
#  4 5 6
#  7 8 9
#  * 0 #
# * = DEL (удалить последнюю цифру)
# # = OK  (подтвердить ввод)

from machine import Pin
import time

ROW_PINS = [8, 9, 10, 11]   # замени на свои GPIO после подключения
COL_PINS = [12, 13, 14]     # замени на свои GPIO после подключения

KEYS = [
    ["1", "2", "3"],
    ["4", "5", "6"],
    ["7", "8", "9"],
    ["*", "0", "#"],
]

rows = [Pin(p, Pin.OUT) for p in ROW_PINS]
cols = [Pin(p, Pin.IN, Pin.PULL_DOWN) for p in COL_PINS]


def read_key() -> str | None:
    """Возвращает нажатую кнопку или None"""
    for r_idx, row in enumerate(rows):
        row.value(1)
        for c_idx, col in enumerate(cols):
            if col.value():
                row.value(0)
                time.sleep_ms(50)  # debounce
                return KEYS[r_idx][c_idx]
        row.value(0)
    return None


def wait_key() -> str:
    """Ждёт нажатия и возвращает символ"""
    while True:
        k = read_key()
        if k is not None:
            while read_key() is not None:  # ждём отпускания
                pass
            return k
        time.sleep_ms(10)


def input_number(prompt: str) -> int:
    """Ввод числа с клавиатуры. * = DEL, # = OK"""
    digits = ""
    display_text(prompt + "\n> ")
    while True:
        k = wait_key()
        if k == "#":
            if digits:
                return int(digits)
        elif k == "*":
            digits = digits[:-1]
        else:
            if len(digits) < 4:  # макс 4 цифры (до 2048)
                digits += k
        display_text(prompt + "\n> " + digits)


# =====================
# E-INK ДИСПЛЕЙ
# Waveshare 2.9" SPI
# =====================

from machine import SPI, Pin as MPin
import time

# Пины подключения (замени после сборки)
RST_PIN  = 4
DC_PIN   = 5
CS_PIN   = 6
BUSY_PIN = 7
SCK_PIN  = 18
MOSI_PIN = 23

spi = SPI(1, baudrate=2000000, polarity=0, phase=0,
          sck=MPin(SCK_PIN), mosi=MPin(MOSI_PIN))
rst  = MPin(RST_PIN,  MPin.OUT)
dc   = MPin(DC_PIN,   MPin.OUT)
cs   = MPin(CS_PIN,   MPin.OUT)
busy = MPin(BUSY_PIN, MPin.IN)

EPD_WIDTH  = 128
EPD_HEIGHT = 296


def epd_reset():
    rst.value(1); time.sleep_ms(200)
    rst.value(0); time.sleep_ms(200)
    rst.value(1); time.sleep_ms(200)


def epd_send_command(cmd):
    dc.value(0); cs.value(0)
    spi.write(bytes([cmd]))
    cs.value(1)


def epd_send_data(data):
    dc.value(1); cs.value(0)
    spi.write(bytes([data]) if isinstance(data, int) else bytes(data))
    cs.value(1)


def epd_wait_busy():
    while busy.value() == 1:
        time.sleep_ms(100)


def epd_init():
    epd_reset()
    epd_wait_busy()
    epd_send_command(0x12)  # SWRESET
    epd_wait_busy()
    epd_send_command(0x01)  # Driver output control
    epd_send_data(0x27); epd_send_data(0x01); epd_send_data(0x00)
    epd_send_command(0x11)  # Data entry mode
    epd_send_data(0x03)
    epd_send_command(0x44)  # Set RAM X
    epd_send_data(0x00); epd_send_data(0x0F)
    epd_send_command(0x45)  # Set RAM Y
    epd_send_data(0x27); epd_send_data(0x01)
    epd_send_data(0x00); epd_send_data(0x00)
    epd_send_command(0x3C)  # Border waveform
    epd_send_data(0x05)
    epd_send_command(0x21)  # Display update control
    epd_send_data(0x00); epd_send_data(0x80)
    epd_send_command(0x18)  # Read built-in temperature sensor
    epd_send_data(0x80)
    epd_send_command(0x4E)  # Set RAM X counter
    epd_send_data(0x00)
    epd_send_command(0x4F)  # Set RAM Y counter
    epd_send_data(0x27); epd_send_data(0x01)
    epd_wait_busy()


def epd_display(buf):
    epd_send_command(0x24)
    epd_send_data(buf)
    epd_send_command(0x22)
    epd_send_data(0xF7)
    epd_send_command(0x20)
    epd_wait_busy()


def epd_sleep():
    epd_send_command(0x10)
    epd_send_data(0x01)


# =====================
# ШРИФТ 8x8 (базовый ASCII)
# =====================

FONT = {
    ' ': [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    '0': [0x3C,0x66,0x6E,0x76,0x66,0x66,0x3C,0x00],
    '1': [0x18,0x38,0x18,0x18,0x18,0x18,0x7E,0x00],
    '2': [0x3C,0x66,0x06,0x0C,0x18,0x30,0x7E,0x00],
    '3': [0x3C,0x66,0x06,0x1C,0x06,0x66,0x3C,0x00],
    '4': [0x06,0x0E,0x1E,0x66,0x7F,0x06,0x06,0x00],
    '5': [0x7E,0x60,0x7C,0x06,0x06,0x66,0x3C,0x00],
    '6': [0x1C,0x30,0x60,0x7C,0x66,0x66,0x3C,0x00],
    '7': [0x7E,0x66,0x0C,0x18,0x18,0x18,0x18,0x00],
    '8': [0x3C,0x66,0x66,0x3C,0x66,0x66,0x3C,0x00],
    '9': [0x3C,0x66,0x66,0x3E,0x06,0x0C,0x38,0x00],
    'A': [0x18,0x3C,0x66,0x7E,0x66,0x66,0x66,0x00],
    'B': [0x7C,0x66,0x66,0x7C,0x66,0x66,0x7C,0x00],
    'C': [0x3C,0x66,0x60,0x60,0x60,0x66,0x3C,0x00],
    'D': [0x78,0x6C,0x66,0x66,0x66,0x6C,0x78,0x00],
    'E': [0x7E,0x60,0x60,0x78,0x60,0x60,0x7E,0x00],
    'F': [0x7E,0x60,0x60,0x78,0x60,0x60,0x60,0x00],
    'G': [0x3C,0x66,0x60,0x6E,0x66,0x66,0x3C,0x00],
    'H': [0x66,0x66,0x66,0x7E,0x66,0x66,0x66,0x00],
    'I': [0x3C,0x18,0x18,0x18,0x18,0x18,0x3C,0x00],
    'J': [0x1E,0x0C,0x0C,0x0C,0x0C,0x6C,0x38,0x00],
    'K': [0x66,0x6C,0x78,0x70,0x78,0x6C,0x66,0x00],
    'L': [0x60,0x60,0x60,0x60,0x60,0x60,0x7E,0x00],
    'M': [0x63,0x77,0x7F,0x6B,0x63,0x63,0x63,0x00],
    'N': [0x66,0x76,0x7E,0x7E,0x6E,0x66,0x66,0x00],
    'O': [0x3C,0x66,0x66,0x66,0x66,0x66,0x3C,0x00],
    'P': [0x7C,0x66,0x66,0x7C,0x60,0x60,0x60,0x00],
    'Q': [0x3C,0x66,0x66,0x66,0x6E,0x3C,0x06,0x00],
    'R': [0x7C,0x66,0x66,0x7C,0x6C,0x66,0x66,0x00],
    'S': [0x3C,0x66,0x60,0x3C,0x06,0x66,0x3C,0x00],
    'T': [0x7E,0x18,0x18,0x18,0x18,0x18,0x18,0x00],
    'U': [0x66,0x66,0x66,0x66,0x66,0x66,0x3C,0x00],
    'V': [0x66,0x66,0x66,0x66,0x66,0x3C,0x18,0x00],
    'W': [0x63,0x63,0x63,0x6B,0x7F,0x77,0x63,0x00],
    'X': [0x66,0x66,0x3C,0x18,0x3C,0x66,0x66,0x00],
    'Y': [0x66,0x66,0x66,0x3C,0x18,0x18,0x18,0x00],
    'Z': [0x7E,0x06,0x0C,0x18,0x30,0x60,0x7E,0x00],
    'a': [0x00,0x00,0x3C,0x06,0x3E,0x66,0x3E,0x00],
    'b': [0x60,0x60,0x7C,0x66,0x66,0x66,0x7C,0x00],
    'c': [0x00,0x00,0x3C,0x66,0x60,0x66,0x3C,0x00],
    'd': [0x06,0x06,0x3E,0x66,0x66,0x66,0x3E,0x00],
    'e': [0x00,0x00,0x3C,0x66,0x7E,0x60,0x3C,0x00],
    'f': [0x1C,0x30,0x30,0x7C,0x30,0x30,0x30,0x00],
    'g': [0x00,0x00,0x3E,0x66,0x66,0x3E,0x06,0x3C],
    'h': [0x60,0x60,0x7C,0x66,0x66,0x66,0x66,0x00],
    'i': [0x18,0x00,0x38,0x18,0x18,0x18,0x3C,0x00],
    'j': [0x06,0x00,0x06,0x06,0x06,0x06,0x66,0x3C],
    'k': [0x60,0x60,0x66,0x6C,0x78,0x6C,0x66,0x00],
    'l': [0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00],
    'm': [0x00,0x00,0x66,0x7F,0x7F,0x6B,0x63,0x00],
    'n': [0x00,0x00,0x7C,0x66,0x66,0x66,0x66,0x00],
    'o': [0x00,0x00,0x3C,0x66,0x66,0x66,0x3C,0x00],
    'p': [0x00,0x00,0x7C,0x66,0x66,0x7C,0x60,0x60],
    'q': [0x00,0x00,0x3E,0x66,0x66,0x3E,0x06,0x06],
    'r': [0x00,0x00,0x7C,0x66,0x60,0x60,0x60,0x00],
    's': [0x00,0x00,0x3E,0x60,0x3C,0x06,0x7C,0x00],
    't': [0x30,0x30,0x7C,0x30,0x30,0x30,0x1C,0x00],
    'u': [0x00,0x00,0x66,0x66,0x66,0x66,0x3E,0x00],
    'v': [0x00,0x00,0x66,0x66,0x66,0x3C,0x18,0x00],
    'w': [0x00,0x00,0x63,0x6B,0x7F,0x3E,0x36,0x00],
    'x': [0x00,0x00,0x66,0x3C,0x18,0x3C,0x66,0x00],
    'y': [0x00,0x00,0x66,0x66,0x3E,0x06,0x3C,0x00],
    'z': [0x00,0x00,0x7E,0x0C,0x18,0x30,0x7E,0x00],
    ':': [0x00,0x18,0x18,0x00,0x18,0x18,0x00,0x00],
    '.': [0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00],
    '-': [0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00],
    '_': [0x00,0x00,0x00,0x00,0x00,0x00,0x7E,0x00],
    '/': [0x06,0x0C,0x18,0x30,0x60,0x00,0x00,0x00],
    'x': [0x00,0x00,0x66,0x3C,0x18,0x3C,0x66,0x00],
}


def draw_char(buf, ch, col, row):
    """Рисует символ в буфере. col/row в символах (8x8 пикселей)"""
    glyph = FONT.get(ch, FONT[' '])
    x0 = col * 8
    y0 = row * 8
    for dy, byte in enumerate(glyph):
        for dx in range(8):
            if byte & (0x80 >> dx):
                px = x0 + dx
                py = y0 + dy
                if 0 <= px < EPD_WIDTH and 0 <= py < EPD_HEIGHT:
                    byte_idx = (py * EPD_WIDTH + px) // 8
                    bit_idx  = 7 - ((py * EPD_WIDTH + px) % 8)
                    buf[byte_idx] &= ~(1 << bit_idx)


def display_text(text: str):
    """Выводит текст на E-Ink. \n = новая строка"""
    buf = bytearray(b'\xff' * (EPD_WIDTH * EPD_HEIGHT // 8))
    col = 0
    row = 0
    for ch in text:
        if ch == '\n':
            col = 0
            row += 1
        else:
            draw_char(buf, ch, col, row)
            col += 1
            if col >= EPD_WIDTH // 8:
                col = 0
                row += 1
    epd_display(buf)


def wait_ok():
    """Ждёт нажатия # (OK) для листания"""
    display_text("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n[# - далее]")
    while wait_key() != "#":
        pass


# =====================
# MAIN
# =====================

def main():
    epd_init()

    # Загружаем wordlist
    with open("english.txt") as f:
        wordlist = [line.strip() for line in f.readlines()]

    # Ввод 23 чисел
    dice_numbers = []
    for i in range(1, 24):
        n = input_number(f"{i}/23:")
        while n < 1 or n > 2048:
            n = input_number(f"{i}/23 (1-2048):")
        dice_numbers.append(n)

    # Генерация мнемоники
    bits = ""
    for n in dice_numbers:
        bits += format(n - 1, '011b')

    entropy_bytes = int(bits[:253] + "000", 2).to_bytes(32, 'big')
    checksum_bits = format(hashlib.sha256(entropy_bytes).digest()[0], '08b')
    full_bits = format(int.from_bytes(entropy_bytes, 'big'), '0256b') + checksum_bits
    words = [wordlist[int(full_bits[i * 11:(i + 1) * 11], 2)] for i in range(24)]
    mnemonic = " ".join(words)

    # Экран 1: seed phrase (12 слов)
    text = "=== SEED PHRASE ===\n"
    for i, word in enumerate(words[:12], 1):
        text += f"{i}. {word}\n"
    display_text(text)
    wait_ok()

    # Экран 2: seed phrase (слова 13-24)
    text = "=== SEED (13-24) ===\n"
    for i, word in enumerate(words[12:], 13):
        text += f"{i}. {word}\n"
    display_text(text)
    wait_ok()

    # Деривация ключей
    seed = mnemonic_to_seed(mnemonic)
    btc_key, _ = derive_path(seed, "m/44'/0'/0'/0/0")
    eth_key, _ = derive_path(seed, "m/44'/60'/0'/0/0")
    sol_key, _ = derive_path(seed, "m/44'/501'/0'/0'")
    sol_priv_b58, sol_addr = sol_keys(sol_key)

    # Экран 3: SOL
    display_text(
        "=== SOLANA ===\n"
        "ADDR:\n" + sol_addr + "\n\n"
        "PRIV:\n" + sol_priv_b58
    )
    wait_ok()

    # Экран 4: ETH
    display_text(
        "=== ETHEREUM ===\n"
        "ADDR:\n" + eth_address(eth_key) + "\n\n"
        "PRIV:\n" + eth_key.hex()
    )
    wait_ok()

    # Экран 5: BTC
    display_text(
        "=== BITCOIN ===\n"
        "ADDR:\n" + btc_address(btc_key) + "\n\n"
        "PRIV:\n" + btc_wif(btc_key)
    )
    wait_ok()

    # Конец
    display_text("=== DONE ===\n\nВыключи устройство.\nВсе данные\nтолько на экране.")
    epd_sleep()


main()