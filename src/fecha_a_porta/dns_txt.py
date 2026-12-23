"""Consulta DNS TXT com socket UDP da biblioteca padrão.

Implementado na mão (sem dependências) só para ler registros TXT —
é o que basta para checar SPF e DMARC. Se qualquer coisa falhar,
levantamos ``ErroDNS`` e quem chama marca "não foi possível verificar":
nunca inventamos resultado.
"""

from __future__ import annotations

import os
import socket
import struct

TIPO_TXT = 16
CLASSE_IN = 1


class ErroDNS(Exception):
    """A consulta DNS não pôde ser concluída ou interpretada."""


def montar_consulta(nome: str, id_consulta: int | None = None) -> bytes:
    """Monta um pacote de consulta DNS pedindo registros TXT de ``nome``."""
    if id_consulta is None:
        id_consulta = int.from_bytes(os.urandom(2), "big")
    cabecalho = struct.pack(">HHHHHH", id_consulta, 0x0100, 1, 0, 0, 0)
    pergunta = b""
    for rotulo in nome.rstrip(".").split("."):
        if not rotulo:
            continue
        codificado = rotulo.encode("idna")
        if len(codificado) > 63:
            raise ErroDNS(f"rótulo DNS longo demais: {rotulo!r}")
        pergunta += bytes([len(codificado)]) + codificado
    pergunta += b"\x00"
    pergunta += struct.pack(">HH", TIPO_TXT, CLASSE_IN)
    return cabecalho + pergunta


def _ler_nome(pacote: bytes, deslocamento: int) -> tuple[str, int]:
    """Lê um nome DNS (com ponteiros de compressão) e devolve (nome, próximo)."""
    partes: list[str] = []
    proximo: int | None = None
    saltos = 0
    while True:
        if deslocamento >= len(pacote):
            raise ErroDNS("pacote DNS truncado ao ler nome")
        tamanho = pacote[deslocamento]
        if tamanho == 0:
            deslocamento += 1
            break
        if tamanho & 0xC0 == 0xC0:  # ponteiro de compressão
            if deslocamento + 1 >= len(pacote):
                raise ErroDNS("ponteiro DNS truncado")
            ponteiro = ((tamanho & 0x3F) << 8) | pacote[deslocamento + 1]
            if proximo is None:
                proximo = deslocamento + 2
            deslocamento = ponteiro
            saltos += 1
            if saltos > 20:
                raise ErroDNS("ponteiros DNS em loop")
            continue
        deslocamento += 1
        rotulo = pacote[deslocamento : deslocamento + tamanho]
        if len(rotulo) < tamanho:
            raise ErroDNS("pacote DNS truncado ao ler rótulo")
        partes.append(rotulo.decode("utf-8", errors="replace"))
        deslocamento += tamanho
    return ".".join(partes), (proximo if proximo is not None else deslocamento)


def analisar_resposta_txt(pacote: bytes) -> list[str]:
    """Extrai os registros TXT de um pacote de resposta DNS.

    Cada registro TXT pode vir em vários pedaços de até 255 bytes;
    eles são concatenados, como manda a especificação.
    """
    if len(pacote) < 12:
        raise ErroDNS("resposta DNS curta demais")
    _id, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", pacote[:12])
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN: o nome não existe — sem registros, não é erro nosso
        return []
    if rcode != 0:
        raise ErroDNS(f"servidor DNS respondeu com erro (rcode={rcode})")

    deslocamento = 12
    for _ in range(qdcount):
        _nome, deslocamento = _ler_nome(pacote, deslocamento)
        deslocamento += 4  # tipo + classe
        if deslocamento > len(pacote):
            raise ErroDNS("pergunta DNS truncada")

    registros: list[str] = []
    for _ in range(ancount):
        _nome, deslocamento = _ler_nome(pacote, deslocamento)
        if deslocamento + 10 > len(pacote):
            raise ErroDNS("resposta DNS truncada")
        tipo, _classe, _ttl, rdlength = struct.unpack(
            ">HHIH", pacote[deslocamento : deslocamento + 10]
        )
        deslocamento += 10
        rdata = pacote[deslocamento : deslocamento + rdlength]
        if len(rdata) < rdlength:
            raise ErroDNS("dados da resposta DNS truncados")
        deslocamento += rdlength
        if tipo != TIPO_TXT:
            continue
        pedacos: list[bytes] = []
        pos = 0
        while pos < len(rdata):
            tamanho = rdata[pos]
            pos += 1
            pedacos.append(rdata[pos : pos + tamanho])
            pos += tamanho
        registros.append(b"".join(pedacos).decode("utf-8", errors="replace"))
    return registros


def consultar_txt(
    nome: str,
    servidor: str = "1.1.1.1",
    porta: int = 53,
    timeout: float = 4.0,
) -> list[str]:
    """Consulta registros TXT de ``nome`` via UDP. Levanta ``ErroDNS`` se falhar."""
    consulta = montar_consulta(nome)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(consulta, (servidor, porta))
            resposta, _origem = sock.recvfrom(4096)
    except OSError as exc:
        raise ErroDNS(f"falha de rede na consulta DNS de {nome}: {exc}") from exc
    return analisar_resposta_txt(resposta)
