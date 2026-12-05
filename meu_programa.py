"""Programa de terminal para assinatura digital de documentos de texto.

Uso:
    python meu_programa.py gerar-chaves
    python meu_programa.py assinar <documento> <assinatura>
    python meu_programa.py verificar <documento> <assinatura>

Utiliza apenas a biblioteca 'cryptography'.
"""

import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# Nomes padrão dos arquivos de chave
ARQUIVO_CHAVE_PRIVADA = "chave_privada.pem"
ARQUIVO_CHAVE_PUBLICA = "chave_publica.pem"

# Hash utilizado tanto na mensagem quanto no MGF1 do padding PSS
HASH = hashes.SHA256()


def mostrar_uso():
    """Exibe o modo de uso do programa."""
    print("Uso:")
    print("  python meu_programa.py gerar-chaves")
    print("  python meu_programa.py assinar <documento> <assinatura>")
    print("  python meu_programa.py verificar <documento> <assinatura>")


def gerar_chaves():
    """Gera um par de chaves RSA de 2048 bits e salva em arquivos PEM."""
    # Cria a chave privada RSA com expoente público padrão (65537)
    chave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    chave_publica = chave_privada.public_key()

    # Serializa a chave privada no formato PEM (sem criptografia, para simplificar)
    pem_privada = chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    # Serializa a chave pública no formato PEM
    pem_publica = chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Grava os arquivos no diretório atual
    with open(ARQUIVO_CHAVE_PRIVADA, "wb") as f:
        f.write(pem_privada)
    with open(ARQUIVO_CHAVE_PUBLICA, "wb") as f:
        f.write(pem_publica)

    print("Chaves pública e privada criadas com sucesso")


def ler_arquivo(caminho):
    """Lê e retorna o conteúdo de um arquivo em bytes, tratando ausência do arquivo."""
    try:
        with open(caminho, "rb") as f:
            return f.read()
    except FileNotFoundError:
        print(f"Erro: arquivo não encontrado: {caminho}")
        sys.exit(1)


def carregar_chave_privada():
    """Carrega a chave privada do arquivo PEM, sugerindo gerar-chaves se ausente."""
    try:
        with open(ARQUIVO_CHAVE_PRIVADA, "rb") as f:
            dados = f.read()
    except FileNotFoundError:
        print(
            f"Erro: chave privada não encontrada ({ARQUIVO_CHAVE_PRIVADA}). "
            "Rode 'python meu_programa.py gerar-chaves' primeiro."
        )
        sys.exit(1)

    return serialization.load_pem_private_key(dados, password=None)


def carregar_chave_publica():
    """Carrega a chave pública do arquivo PEM, sugerindo gerar-chaves se ausente."""
    try:
        with open(ARQUIVO_CHAVE_PUBLICA, "rb") as f:
            dados = f.read()
    except FileNotFoundError:
        print(
            f"Erro: chave pública não encontrada ({ARQUIVO_CHAVE_PUBLICA}). "
            "Rode 'python meu_programa.py gerar-chaves' primeiro."
        )
        sys.exit(1)

    return serialization.load_pem_public_key(dados)


def assinar(documento, arquivo_assinatura):
    """Assina o documento com a chave privada e grava a assinatura em disco."""
    # Lê o documento original em bytes
    dados = ler_arquivo(documento)
    chave_privada = carregar_chave_privada()

    # Assina usando RSA + PSS (MGF1 com SHA-256, salt máximo) e hash SHA-256
    assinatura = chave_privada.sign(
        dados,
        padding.PSS(mgf=padding.MGF1(HASH), salt_length=padding.PSS.MAX_LENGTH),
        HASH,
    )

    # Grava a assinatura (bytes brutos) no arquivo informado
    try:
        with open(arquivo_assinatura, "wb") as f:
            f.write(assinatura)
    except OSError as erro:
        print(f"Erro ao gravar a assinatura '{arquivo_assinatura}': {erro}")
        sys.exit(1)

    print(f"Assinatura gerada com sucesso para {documento}: {arquivo_assinatura}")


def verificar(documento, arquivo_assinatura):
    """Verifica se a assinatura corresponde ao documento usando a chave pública."""
    # Lê o documento e a assinatura em bytes
    dados = ler_arquivo(documento)
    assinatura = ler_arquivo(arquivo_assinatura)
    chave_publica = carregar_chave_publica()

    try:
        # Verifica a assinatura com os mesmos parâmetros usados na assinatura
        chave_publica.verify(
            assinatura,
            dados,
            padding.PSS(mgf=padding.MGF1(HASH), salt_length=padding.PSS.MAX_LENGTH),
            HASH,
        )
        print(f"Assinatura Válida para {documento}")
    except InvalidSignature:
        print(
            "Assinatura inválida: o documento foi adulterado ou não corresponde "
            "à assinatura deste remetente"
        )
        sys.exit(1)


def main():
    """Lê os argumentos da linha de comando e executa o comando solicitado."""
    # Verifica se algum comando foi informado
    if len(sys.argv) < 2:
        mostrar_uso()
        sys.exit(1)

    comando = sys.argv[1]

    if comando == "gerar-chaves":
        # O comando gerar-chaves não recebe argumentos extras
        if len(sys.argv) != 2:
            mostrar_uso()
            sys.exit(1)
        gerar_chaves()

    elif comando == "assinar":
        # Espera exatamente: assinar <documento> <assinatura>
        if len(sys.argv) != 4:
            mostrar_uso()
            sys.exit(1)
        assinar(sys.argv[2], sys.argv[3])

    elif comando == "verificar":
        # Espera exatamente: verificar <documento> <assinatura>
        if len(sys.argv) != 4:
            mostrar_uso()
            sys.exit(1)
        verificar(sys.argv[2], sys.argv[3])

    else:
        # Comando desconhecido
        print(f"Erro: comando desconhecido: {comando}")
        mostrar_uso()
        sys.exit(1)


if __name__ == "__main__":
    main()
