"""Modelos de dados do Fecha a Porta."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

# Penalidade de cada severidade na nota final (0–100), mesmo espírito do ProvaReal.
PENALIDADES = {
    "critica": 25,
    "alta": 15,
    "media": 8,
    "baixa": 4,
    "info": 0,
}

ROTULOS_SEVERIDADE = {
    "critica": "Crítica",
    "alta": "Alta",
    "media": "Média",
    "baixa": "Baixa",
    "info": "Informativo",
}

ORDEM_SEVERIDADE = {nome: i for i, nome in enumerate(PENALIDADES)}


@dataclass
class Achado:
    """Um problema (ou observação) encontrado na auditoria."""

    id: str
    titulo: str
    severidade: str  # critica | alta | media | baixa | info
    o_que_e: str
    por_que_importa: str
    como_fechar: str
    evidencia: str = ""

    def __post_init__(self) -> None:
        if self.severidade not in PENALIDADES:
            raise ValueError(f"severidade desconhecida: {self.severidade!r}")

    @property
    def penalidade(self) -> int:
        return PENALIDADES[self.severidade]

    def to_dict(self) -> dict:
        dados = asdict(self)
        dados["rotulo_severidade"] = ROTULOS_SEVERIDADE[self.severidade]
        dados["penalidade"] = self.penalidade
        return dados


@dataclass
class ResultadoAuditoria:
    dominio: str
    achados: list[Achado] = field(default_factory=list)
    checagens_realizadas: list[str] = field(default_factory=list)
    demo: bool = False
    gerado_em: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    @property
    def nota(self) -> int:
        return max(0, 100 - sum(a.penalidade for a in self.achados))

    @property
    def achados_ordenados(self) -> list[Achado]:
        return sorted(
            self.achados,
            key=lambda a: (ORDEM_SEVERIDADE[a.severidade], a.titulo),
        )

    def contagem_por_severidade(self) -> dict[str, int]:
        contagem = {nome: 0 for nome in PENALIDADES}
        for achado in self.achados:
            contagem[achado.severidade] += 1
        return contagem

    def veredito(self) -> str:
        nota = self.nota
        if nota >= 90:
            return "Portas bem fechadas. Manutenção em dia."
        if nota >= 70:
            return "Quase tudo fechado — faltam alguns trincos."
        if nota >= 40:
            return "Tem porta aberta. Vale corrigir nesta semana."
        return "Porta escancarada. Corrija os itens críticos hoje."

    def to_dict(self) -> dict:
        return {
            "ferramenta": "Fecha a Porta",
            "versao": "0.1.0",
            "dominio": self.dominio,
            "demo": self.demo,
            "gerado_em": self.gerado_em,
            "nota": self.nota,
            "veredito": self.veredito(),
            "contagem_por_severidade": self.contagem_por_severidade(),
            "checagens_realizadas": list(self.checagens_realizadas),
            "achados": [a.to_dict() for a in self.achados_ordenados],
        }
