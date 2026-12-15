"""Grafo de conexiones. Exporta a Graphviz, Mermaid, GraphML y Neo4j CSV."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import networkx as nx


class Graph:
    def __init__(self) -> None:
        self.g: nx.MultiDiGraph = nx.MultiDiGraph()

    def add_entity(self, ent, module: str) -> None:
        if ent.key in self.g:
            if ent.parent and ent.parent != ent.key and not self.g.has_edge(ent.parent, ent.key):
                self.g.add_edge(ent.parent, ent.key, module=module, rel="derived_from")
            return
        self.g.add_node(ent.key, type=ent.type.value, value=ent.value,
                        depth=ent.depth, source=ent.source)
        if ent.parent and ent.parent != ent.key:
            self.g.add_edge(ent.parent, ent.key, module=module, rel="derived_from")

    def add_finding(self, res) -> None:
        if res.entity.key not in self.g:
            self.add_entity(res.entity, res.module)
        nid = f"finding:{res.id}"
        self.g.add_node(nid, type="finding", value=res.title,
                        severity=res.severity.value, module=res.module)
        self.g.add_edge(res.entity.key, nid, rel="has_finding", module=res.module)

    def stats(self) -> dict:
        return {"nodes": self.g.number_of_nodes(), "edges": self.g.number_of_edges()}

    def export(self, out: Path, fmt: str = "dot") -> Path:
        out.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "dot":
            g: nx.MultiDiGraph = nx.MultiDiGraph()
            for n, d in self.g.nodes(data=True):
                g.add_node(f'"{n}"', label='"' + str(d.get("value", n))[:60].replace('"', "'").replace("\\", "/") + '"', type=d.get("type", ""))
            for u, v, d in self.g.edges(data=True):
                g.add_edge(f'"{u}"', f'"{v}"', label=f'"{d.get("rel", "")}"')
            nx.nx_pydot.write_dot(g, str(out))
        elif fmt == "graphml":
            nx.write_graphml(self.g, str(out))
        elif fmt == "json":
            out.write_text(json.dumps(nx.node_link_data(self.g, edges="edges"), indent=2))
        elif fmt == "mermaid":
            lines = ["flowchart LR"]
            ids = {n: f"n{i}" for i, n in enumerate(self.g.nodes())}
            for n, d in self.g.nodes(data=True):
                label = str(d.get("value", n))[:48].replace('"', "'").replace("[", "(").replace("]", ")")
                shape = ("((", "))") if d.get("type") == "finding" else ("[", "]")
                lines.append(f'  {ids[n]}{shape[0]}"{label}"{shape[1]}')
            for u, v in self.g.edges():
                lines.append(f"  {ids[u]} --> {ids[v]}")
            out.write_text("\n".join(lines), encoding="utf-8")
        elif fmt == "neo4j":
            out = out.with_suffix(".csv")
            with out.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["id", "label", "type"])
                for n, d in self.g.nodes(data=True):
                    w.writerow([n, d.get("value", ""), d.get("type", "")])
            with out.with_name(out.stem + "_edges.csv").open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["source", "target", "rel", "module"])
                for u, v, d in self.g.edges(data=True):
                    w.writerow([u, v, d.get("rel", ""), d.get("module", "")])
        else:
            raise ValueError(f"formato desconocido: {fmt}")
        return out
