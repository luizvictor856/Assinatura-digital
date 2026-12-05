# Assinatura Digital de Documentos de Texto

Programa de terminal em Python para assinatura digital de documentos de texto
usando criptografia assimétrica RSA de 2048 bits, com padding PSS (MGF1 com
SHA-256 e salt máximo) e hash SHA-256, por meio da biblioteca `cryptography`.

## Integrante

- Luiz Victor Carneiro Bueno (trabalho individual)

## Pré-requisitos

- Python 3.8 ou superior
- Biblioteca `cryptography`, instalável com:

```bash
pip install cryptography
```

## Uso

### 1) Gerar as chaves

Gera o par de chaves RSA e salva os arquivos `chave_privada.pem` e
`chave_publica.pem` na pasta atual.

```bash
python meu_programa.py gerar-chaves
```

Saída esperada:

```text
Chaves pública e privada criadas com sucesso
```

### 2) Assinar um documento

Lê o documento em bytes, assina com a `chave_privada.pem` e grava a assinatura
no arquivo indicado.

```bash
python meu_programa.py assinar documento.txt assinatura.sig
```

Saída esperada:

```text
Assinatura gerada com sucesso para documento.txt: assinatura.sig
```

### 3) Verificar uma assinatura

Verifica a assinatura usando a `chave_publica.pem`.

```bash
python meu_programa.py verificar documento.txt assinatura.sig
```

Saída esperada (assinatura válida):

```text
Assinatura Válida para documento.txt
```

Se o documento for alterado (ou não corresponder à assinatura gerada por este
remetente), a verificação falha e o programa imprime:

```text
Assinatura inválida: o documento foi adulterado ou não corresponde à assinatura deste remetente
```

## Observação sobre o Windows

No Windows, caso o comando `python` não esteja disponível, utilize `py` em seu
lugar, por exemplo:

```bash
py meu_programa.py gerar-chaves
```

## Aviso de segurança

A `chave_privada.pem` **não deve ser compartilhada** com ninguém. Ela é a
responsável por gerar as assinaturas e deve ser mantida em local seguro.
Compartilhe apenas a `chave_publica.pem`, que é usada para verificar as
assinaturas.
