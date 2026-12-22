"""to_graph_html() builds a vis-network DataSet, which throws at the browser's
JS layer on a duplicate node id (confirmed live: a real single-target scan
blanked the whole graph with 'Cannot add item: item with id X already exists').
That happens whenever the root domain and its only host - or an endpoint's own
URL - are the exact same string, which is the common case for a single-target
scan, not a rare edge case. These tests guard the node ids stay unique."""
from c0mr4de.surface.model import AttackSurface
from c0mr4de.surface.render import to_graph_html
import json


def _node_ids(html: str) -> list[str]:
    start = html.index("new vis.DataSet(") + len("new vis.DataSet(")
    end = html.index(");", start)
    nodes = json.loads(html[start:end])
    return [n["id"] for n in nodes]


def test_root_equal_to_only_host_has_no_duplicate_node():
    surf = AttackSurface(domain="127.0.0.1:8899")
    surf.host("127.0.0.1:8899")
    ids = _node_ids(to_graph_html(surf))
    assert len(ids) == len(set(ids)) == 1


def test_root_equal_to_host_still_carries_risk_color():
    surf = AttackSurface(domain="127.0.0.1:8899")
    surf.add_port("127.0.0.1:8899", 8899, "http")
    html = to_graph_html(surf)
    start = html.index("new vis.DataSet(") + len("new vis.DataSet(")
    end = html.index(");", start)
    nodes = json.loads(html[start:end])
    assert len(nodes) == 1
    assert nodes[0]["shape"] == "diamond"  # still the root's shape


def test_root_equal_to_endpoint_url_has_no_duplicate_node():
    surf = AttackSurface(domain="http://127.0.0.1:8899")
    surf.add_endpoint("http://127.0.0.1:8899", status=200)
    ids = _node_ids(to_graph_html(surf))
    assert len(ids) == len(set(ids))


def test_distinct_root_host_and_endpoint_all_present():
    surf = AttackSurface(domain="example.com")
    surf.host("api.example.com")
    surf.add_endpoint("https://api.example.com/login", status=200)
    ids = _node_ids(to_graph_html(surf))
    assert len(ids) == len(set(ids)) == 3
    assert "example.com" in ids and "api.example.com" in ids and "https://api.example.com/login" in ids
