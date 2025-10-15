from __future__ import annotations
import argparse
import base64
import datetime
import json
import os
import random
from dataclasses import dataclass
from typing import List, Tuple

BLOCK_SIZE: int = 5
KEY_STRING: str = "76033"
PRINTABLE_ASCII_START: int = 32
PRINTABLE_ASCII_END: int = 126
PRINTABLE_RANGE: int = PRINTABLE_ASCII_END - PRINTABLE_ASCII_START + 1


@dataclass
class CipherHeader:
    algorithm: str
    mode: str
    key: str
    block_size: int
    iv: str | None
    padding: str
    timestamp_iso: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "algorithm": self.algorithm,
                "mode": self.mode,
                "key": self.key,
                "block_size": self.block_size,
                "iv": self.iv,
                "padding": self.padding,
                "timestamp_iso": self.timestamp_iso,
            },
            ensure_ascii=False,
            indent=2,
        )


def convert_key_string_to_shift_list(key: str) -> List[int]:
    """Converte a chave em uma lista de deslocamentos numéricos."""
    shifts: List[int] = []
    for ch in key:
        if ch.isdigit():
            shifts.append(int(ch))
        elif ch.isalpha():
            shifts.append(ord(ch.upper()) - ord("A"))
        else:
            shifts.append(ord(ch) % PRINTABLE_RANGE)
    if len(shifts) < BLOCK_SIZE:
        shifts.extend([0] * (BLOCK_SIZE - len(shifts)))
    if len(shifts) > BLOCK_SIZE:
        shifts = shifts[:BLOCK_SIZE]
    return shifts


def pkcs7_pad_text(text: str, block_size: int) -> str:
    """Aplica padding estilo PKCS#7 ao texto (baseado em número de caracteres)."""
    length = len(text)
    needed = block_size - (length % block_size)
    if needed == 0:
        needed = block_size
    pad_char = chr(PRINTABLE_ASCII_START + needed - 1)
    return text + pad_char * needed


def pkcs7_unpad_text(padded_text: str, key_shifts: List[int] | None = None) -> str:
    """Remove o padding estilo PKCS#7 e valida o resultado."""
    if not padded_text:
        return padded_text
    last_char = padded_text[-1]
    # Primeiro, tentativa pelo novo esquema: padding é um caractere imprimível
    pad_len = ord(last_char) - PRINTABLE_ASCII_START + 1
    if 1 <= pad_len <= BLOCK_SIZE:
        expected_pad_char = chr(PRINTABLE_ASCII_START + pad_len - 1)
        if padded_text[-pad_len:] == expected_pad_char * pad_len:
            return padded_text[:-pad_len]

    # Fallback para arquivos legados: padding original era chr(n) (não imprimível)
    # que, após o mapeamento para a faixa imprimível, resulta em um run de
    # caracteres idênticos no final. Detectamos o comprimento máximo do run
    # final e o usamos como tamanho do padding se estiver entre 1 e BLOCK_SIZE.
    run_len = 1
    i = len(padded_text) - 2
    while i >= 0 and padded_text[i] == padded_text[-1] and run_len < BLOCK_SIZE:
        run_len += 1
        i -= 1
    if 1 <= run_len <= BLOCK_SIZE:
        # Caso especial: evite remover 1 caractere se isso puder ser
        # ambíguo — mas para compatibilidade removemos também.
        return padded_text[:-run_len]

    raise ValueError("Tamanho de padding inválido")


def chunk_string_into_blocks(text: str, block_size: int) -> List[str]:
    """Divide o texto em blocos fixos de tamanho definido."""
    return [text[i : i + block_size] for i in range(0, len(text), block_size)]


def shift_character_by_amount(char: str, shift: int) -> str:
    """Desloca um caractere dentro da faixa ASCII imprimível."""
    code = ord(char)
    offset = (code - PRINTABLE_ASCII_START) % PRINTABLE_RANGE
    shifted_offset = (offset + shift) % PRINTABLE_RANGE
    return chr(PRINTABLE_ASCII_START + shifted_offset)


def unshift_character_by_amount(char: str, shift: int) -> str:
    """Inverte o deslocamento aplicado a um caractere."""
    return shift_character_by_amount(char, -shift)


def encrypt_block_with_vigenere_like(block: str, key_shifts: List[int]) -> str:
    """Cifra um bloco (5 caracteres) usando os deslocamentos da chave."""
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"Bloco deve ter {BLOCK_SIZE} caracteres")
    return "".join(
        shift_character_by_amount(ch, key_shifts[idx]) for idx, ch in enumerate(block)
    )


def decrypt_block_with_vigenere_like(block: str, key_shifts: List[int]) -> str:
    """Decifra um bloco cifrado anteriormente."""
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"Bloco deve ter {BLOCK_SIZE} caracteres")
    return "".join(
        unshift_character_by_amount(ch, key_shifts[idx]) for idx, ch in enumerate(block)
    )


def generate_random_iv(block_size: int) -> str:
    """Gera um vetor de inicialização (IV) aleatório com caracteres ASCII imprimíveis."""
    return "".join(
        chr(random.randint(PRINTABLE_ASCII_START, PRINTABLE_ASCII_END))
        for _ in range(block_size)
    )


def ecb_encrypt_full_text(plaintext: str, key_shifts: List[int]) -> str:
    """Cifra o texto completo no modo ECB (cada bloco independentemente)."""
    padded = pkcs7_pad_text(plaintext, BLOCK_SIZE)
    blocks = chunk_string_into_blocks(padded, BLOCK_SIZE)
    cipher_blocks = [encrypt_block_with_vigenere_like(b, key_shifts) for b in blocks]
    return "".join(cipher_blocks)


def ecb_decrypt_full_text(ciphertext: str, key_shifts: List[int]) -> str:
    """Decifra o texto completo no modo ECB e remove o padding."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Tamanho do texto cifrado não é múltiplo do tamanho do bloco")
    blocks = chunk_string_into_blocks(ciphertext, BLOCK_SIZE)
    plain_blocks = [decrypt_block_with_vigenere_like(b, key_shifts) for b in blocks]
    plaintext_padded = "".join(plain_blocks)
    return pkcs7_unpad_text(plaintext_padded)


def cfb_encrypt_full_text(
    plaintext: str, key_shifts: List[int], iv: str
) -> Tuple[str, str]:
    """Cifra o texto completo no modo CFB (nível de bloco)."""
    padded = pkcs7_pad_text(plaintext, BLOCK_SIZE)
    blocks = chunk_string_into_blocks(padded, BLOCK_SIZE)
    prev_cipher = iv
    cipher_blocks: List[str] = []
    for block in blocks:
        keystream_block = encrypt_block_with_vigenere_like(prev_cipher, key_shifts)
        cipher_block = "".join(
            shift_character_by_amount(chr((ord(pch) ^ ord(kch)) % 256), 0)
            for pch, kch in zip(block, keystream_block)
        )
        cipher_blocks.append(cipher_block)
        prev_cipher = cipher_block
    return "".join(cipher_blocks), iv


def cfb_decrypt_full_text(ciphertext: str, key_shifts: List[int], iv: str) -> str:
    """Decifra o texto completo no modo CFB (nível de bloco)."""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Tamanho do texto cifrado não é múltiplo do tamanho do bloco")
    blocks = chunk_string_into_blocks(ciphertext, BLOCK_SIZE)
    prev_cipher = iv
    plain_blocks: List[str] = []
    for block in blocks:
        keystream_block = encrypt_block_with_vigenere_like(prev_cipher, key_shifts)
        plain_block = "".join(
            chr((ord(cch) ^ ord(kch)) % 256) for cch, kch in zip(block, keystream_block)
        )
        plain_block = "".join(shift_character_by_amount(ch, 0) for ch in plain_block)
        plain_blocks.append(plain_block)
        prev_cipher = block
    padded_plaintext = "".join(plain_blocks)
    return pkcs7_unpad_text(padded_plaintext)


def encode_ciphertext_to_base64(ciphertext: str) -> str:
    """Codifica o texto cifrado em Base64."""
    raw_bytes = ciphertext.encode("utf-8", errors="surrogatepass")
    return base64.b64encode(raw_bytes).decode("ascii")


def decode_ciphertext_from_base64(b64text: str) -> str:
    """Decodifica o texto cifrado de Base64 para string."""
    raw_bytes = base64.b64decode(b64text)
    return raw_bytes.decode("utf-8", errors="surrogatepass")


def create_header_for_process(mode: str, key: str, iv: str | None) -> CipherHeader:
    return CipherHeader(
        algorithm="Vigenere-like-block",
        mode=mode,
        key=key,
        block_size=BLOCK_SIZE,
        iv=iv,
        padding="PKCS7-like",
        timestamp_iso=datetime.datetime.utcnow().isoformat() + "Z",
    )


def process_encrypt(
    plaintext: str, mode: str, key: str, iv: str | None = None
) -> Tuple[str, str]:
    """Executa a criptografia completa e retorna (header_json, b64_ciphertext)."""
    key_shifts = convert_key_string_to_shift_list(key)
    if mode.upper() == "ECB":
        ciphertext = ecb_encrypt_full_text(plaintext, key_shifts)
        header = create_header_for_process("ECB", key, None)
    elif mode.upper() == "CFB":
        used_iv = iv or generate_random_iv(BLOCK_SIZE)
        ciphertext, _ = cfb_encrypt_full_text(plaintext, key_shifts, used_iv)
        header = create_header_for_process("CFB", key, used_iv)
    else:
        raise ValueError("Modo inválido: use ECB ou CFB")
    b64 = encode_ciphertext_to_base64(ciphertext)
    return header.to_json(), b64


def process_decrypt(
    b64ciphertext: str,
    mode: str,
    key: str,
    iv: str | None = None,
    header_json: str | None = None,
) -> Tuple[str, str]:
    """Executa a descriptografia completa e retorna (header_json, plaintext)."""
    key_shifts = convert_key_string_to_shift_list(key)
    ciphertext = decode_ciphertext_from_base64(b64ciphertext)
    if mode.upper() == "ECB":
        plaintext = ecb_decrypt_full_text(ciphertext, key_shifts)
        header = create_header_for_process("ECB", key, None)
    elif mode.upper() == "CFB":
        used_iv = iv
        if not used_iv and header_json:
            try:
                parsed = json.loads(header_json)
                used_iv = parsed.get("iv")
            except Exception:
                used_iv = None
        if not used_iv:
            raise ValueError("IV é necessário para descriptografia no modo CFB")
        plaintext = cfb_decrypt_full_text(ciphertext, key_shifts, used_iv)
        header = create_header_for_process("CFB", key, used_iv)
    else:
        raise ValueError("Modo inválido: use ECB ou CFB")
    return header.to_json(), plaintext


def write_text_to_file(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def read_text_from_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def parse_command_line_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cifra de blocos Vigenère (5 caracteres)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("input_path")
    encrypt_parser.add_argument("output_path")
    encrypt_parser.add_argument("--mode", choices=["ECB", "CFB"], default="ECB")
    encrypt_parser.add_argument("--key", default=KEY_STRING)
    encrypt_parser.add_argument("--iv", default=None)

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("input_path")
    decrypt_parser.add_argument("output_path")
    decrypt_parser.add_argument("--mode", choices=["ECB", "CFB"], default="ECB")
    decrypt_parser.add_argument("--key", default=KEY_STRING)
    decrypt_parser.add_argument("--iv", default=None)
    decrypt_parser.add_argument("--header_path", default=None)

    return parser.parse_args()


def main() -> None:
    args = parse_command_line_arguments()

    if args.command == "encrypt":
        plaintext = read_text_from_file(args.input_path)
        header_json, b64_cipher = process_encrypt(
            plaintext, args.mode, args.key, args.iv
        )
        write_text_to_file(args.output_path, b64_cipher)
        header_path = args.output_path + ".header.json"
        write_text_to_file(header_path, header_json)
        print("--- CABEÇALHO DE CRIPTOGRAFIA ---")
        print(header_json)
        print("--- CÓDIGO CIFRADO (Base64, primeiros 256 caracteres) ---")
        print(b64_cipher[:256])
        print("--- ARQUIVOS GERADOS ---")
        print(args.output_path)
        print(header_path)

    elif args.command == "decrypt":
        b64_cipher = read_text_from_file(args.input_path)
        header_json = None
        if args.header_path and os.path.exists(args.header_path):
            header_json = read_text_from_file(args.header_path)
        header_json_used, plaintext = process_decrypt(
            b64_cipher, args.mode, args.key, args.iv, header_json
        )
        write_text_to_file(args.output_path, plaintext)
        print("--- CABEÇALHO DE DESCRIPTOGRAFIA ---")
        print(header_json_used)
        print("--- TEXTO DECIFRADO (primeiros 512 caracteres) ---")
        print(plaintext[:512])
        print("--- ARQUIVOS GERADOS ---")
        print(args.output_path)


main()
