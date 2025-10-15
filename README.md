# README - Cifra de Vigenère em Blocos

## Descrição Geral

Este projeto implementa a **Cifra de Vigenère** adaptada para trabalhar com **blocos de 5 caracteres**, utilizando como chave padrão o valor `76033`. O código também permite escolher entre dois modos de operação para o tratamento de blocos repetidos:

* **ECB (Electronic Code Book)** — cada bloco é cifrado independentemente.
* **CFB (Cipher Feedback)** — cada bloco depende do bloco anterior, adicionando encadeamento e mais segurança.

Além disso, o sistema gera um **cabeçalho JSON** que documenta o processo de criptografia (modo, chave, padding, IV, etc.), facilitando a posterior descriptografia.

---

## Estrutura do Projeto

```
main.py   # Código principal
README.md  # Este arquivo de documentação
```

---

## Funcionalidades Principais

1. **Leitura de arquivo de texto para criptografia ou descriptografia**.
2. **Divisão em blocos de 5 caracteres**, correspondendo ao tamanho da chave.
3. **Implementação da cifra de Vigenère**, onde cada caractere é deslocado com base na chave numérica.
4. **Tratamento de padding (PKCS#7)** para completar o último bloco.
5. **Modos de operação:**

   * `ECB`: Cifra bloco a bloco de forma independente.
   * `CFB`: Cada bloco é combinado com o anterior para aumentar a segurança.
6. **Geração automática de cabeçalho JSON** com metadados da criptografia.
7. **Base64 encoding** para garantir portabilidade do texto cifrado.
8. **Interface de linha de comando (CLI)** para fácil uso.

---

## Uso via Linha de Comando

### Criptografar (modo ECB)

```bash
python3 main.py encrypt input.txt output.enc --mode ECB
```

### Descriptografar (modo ECB)

```bash
python3 main.py decrypt output.enc decrypted.txt --mode ECB --header_path output.enc.header.json
```

### Criptografar (modo CFB)

```bash
python3 main.py encrypt input.txt output_cfb.enc --mode CFB
```

### Descriptografar (modo CFB)

```bash
python3 main.py decrypt output_cfb.enc decrypted.txt --mode CFB --header_path output_cfb.enc.header.json
```

---

## Etapas do Processo de Criptografia

1. **Leitura do arquivo de entrada.**
2. **Divisão em blocos de 5 caracteres.**
3. **Geração de padding (se necessário).**
4. **Aplicação da Cifra de Vigenère:**

   * Para cada caractere do bloco, soma-se o valor ASCII da chave (cíclica) e do caractere original.
5. **Aplicação do modo de operação (ECB/CFB).**
6. **Codificação em Base64.**
7. **Geração do cabeçalho JSON.**
8. **Gravação do resultado no arquivo de saída.**

---

## Etapas do Processo de Descriptografia

1. **Leitura do arquivo criptografado.**
2. **Decodificação Base64.**
3. **Leitura do cabeçalho JSON para recuperar os parâmetros.**
4. **Reversão da Cifra de Vigenère:**

   * Subtrai-se o valor da chave numérica de cada caractere cifrado.
5. **Remoção do padding (PKCS#7).**
6. **Gravação do texto original no arquivo de saída.**

---

## Estrutura do Cabeçalho JSON

Exemplo:

```json
{
  "algorithm": "Vigenere",
  "mode": "CFB",
  "key": "76033",
  "block_size": 5,
  "iv": "ABCDX",
  "padding": "PKCS7",
  "timestamp": "2025-10-14T21:00:00Z"
}
```