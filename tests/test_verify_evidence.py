"""race_condition, business_logic, idor and path_traversal confirm on evidence, not on how the replies look. Each
runs against a loopback app that has a safe and a vulnerable version of the same endpoint."""
import base64
import http.server
import json
import threading
import time
import urllib.parse

import pytest

from c0mr4de import scope, verifier
from c0mr4de.tools.verify import verify_finding

OWN = {"email": "me@x.example", "phone": "555-0001", "name": "Me"}
VICTIM = {"email": "victim@x.example", "phone": "555-0199", "name": "Vic Tim"}


class Shop:
    def reset(self):
        self.lock = threading.Lock()
        self.redeemed, self.attempts, self.orders, self.hits = [], [], [], []
        self.all_checked = threading.Barrier(10, timeout=10)   # holds the race window open


shop = Shop()


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        shop.hits.append(path)
        status, body = 200, {}
        if path == "/redeem/safe":                 # check and write are one step
            shop.attempts.append("SAVE10")
            with shop.lock:
                first = not shop.redeemed
                if first:
                    shop.redeemed.append("SAVE10")
            body = {"message": "coupon applied" if first else "coupon already used"}
        elif path == "/redeem/racy":               # check, (window), write
            if shop.redeemed:
                body = {"message": "coupon already used"}
            else:
                shop.all_checked.wait()
                shop.redeemed.append("SAVE10")
                body = {"message": "coupon applied"}
        elif path == "/redeem/unlimited":          # no limit at all: a bug, but not a race
            shop.redeemed.append("SAVE10")
            body = {"message": "coupon applied"}
        elif path == "/redeem/quiet":              # one step, and the same reply whether applied or refused
            with shop.lock:
                if not shop.redeemed:
                    shop.redeemed.append("SAVE10")
            body = {"message": "request received"}
        elif path == "/redeem/busy":               # locked; a refusal during the write reads unlike a later one
            with shop.lock:
                win = not shop.redeemed
                if win:
                    shop.redeemed.append("SAVE10")
                    shop.busy_until = time.time() + 0.7
            msg = "coupon applied" if win else "please wait" if time.time() < shop.busy_until else "coupon already used"
            if win:
                time.sleep(0.7)
            body = {"message": msg}
        elif path == "/redeem/one-busy":           # locked; exactly one refusal is worded unlike the others
            with shop.lock:
                shop.attempts.append("SAVE10")
                turn = len(shop.attempts)
                if turn == 1:
                    shop.redeemed.append("SAVE10")
            body = {"message": {1: "coupon applied", 2: "please wait"}.get(turn, "coupon already used")}
        elif path == "/redeem/racy-reference":     # racy; every success has a reference of its own
            if shop.redeemed:
                body = {"message": "coupon already used"}
            else:
                turn = shop.all_checked.wait()
                shop.redeemed.append("SAVE10")
                body = {"message": "coupon applied", "reference": f"7F3A-{chr(65 + turn) * 4}-{chr(65 + turn) * 4}"}
        elif path == "/history":
            body = {"redeemed": [{"code": c} for c in shop.redeemed]}
        elif path == "/history/verbose":           # names the code twice per redemption
            body = {"redeemed": [{"code": c, "note": f"{c} applied"} for c in shop.redeemed]}
        elif path == "/history/attempts":          # logs refused attempts too
            body = {"log": shop.attempts}
        elif path == "/history/breaks":            # readable until something is redeemed
            status = 500 if shop.redeemed else 200
        elif path == "/orders/breaks":             # readable until the tampered order exists
            status = 500 if 21 in shop.orders else 200
        elif path == "/view/safe":                 # opens nothing: only repeats the name
            body = {"error_msg": "cannot open " + q.get("file", "")}
        elif path == "/view/leaky":                # reads outside its folder
            body = {"content": "internal: project-orchid budget" if q.get("file") == "../secret.txt" else "Welcome"}
        elif path == "/cart/safe":                 # ignores the client's price, but echoes it
            shop.orders.append(100)
            body = {"submitted_price": q.get("price"), "charged": 100}
        elif path == "/cart/trusting":             # charges whatever price the client sent
            charged = int(q["price"]) * 3
            shop.orders.append(charged)
            body = {"submitted_price": q["price"], "charged": charged}
        elif path == "/cart/formatting":           # charges its own price, prints yours back reformatted
            price = int(q["price"])
            body = {"charged": 100, "shown": [
                f"{price:,}.00", f"{price:,}".replace(",", " "), f"{price:,}.00".translate(str.maketrans(",.", ".,")),
                f"${price / 100:,.2f}", f"Total: ${price * 100:,}",
                f"{price:,}".replace(",", "&nbsp;"), f"Sum {price:,}".replace(",", "&#160;")]}
        elif path == "/cart/refusing":             # charges its own price and says which one it refused
            price = int(q["price"])
            body = {"charged": 100}
            if price != 100:
                body["note"] = f"We cannot accept -${-price}.00 ({price * 100} cents, {price * 3 / 10:.1f} would be 30%)"
        elif path == "/account/safe":              # only the caller's record; prints the asked id, grouped
            body = {"heading": f"Account {int(q['id']):,}", "profile": OWN}
        elif path == "/account/html":              # the same, with an HTML entity between the groups
            body = {"heading": f"Account {int(q['id']):,}".replace(",", "&nbsp;"), "profile": OWN}
        elif path == "/account/leaky":
            body = {"heading": f"Account {int(q['id']):,}", "profile": VICTIM if q["id"] == "1000" else OWN}
        elif path == "/api/v1/people":             # any record, no ownership check
            body = {"card": "Phone +1 555 0100, born 1990-01-12. Account 1,000, opened 2024-03-05" if q["id"] == "1000"
                    else "Phone +1 555 0199, born 1988-07-30. Account 1,002, opened 2023-05-06"}
        elif path == "/account/counted":           # only the caller's record; the asked id among other numbers
            body = {"heading": f"Account {int(q['id']):,} of 5,000, page {q['id']}, 2 results", "profile": OWN}
        elif path == "/orders":
            body = {"orders": [{"charged": c} for c in shop.orders]}
        elif path == "/profile/safe":              # only ever the caller's own record
            body = {"query": q.get("email"), "profile": OWN}
        elif path == "/profile/leaky":             # any record, no ownership check
            body = {"profile": VICTIM if q.get("email") == VICTIM["email"] else OWN}
        else:
            status, body = 404, {"error": "no such page"}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 64


@pytest.fixture(scope="module")
def base():
    server = Server(("127.0.0.1", 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def fresh():
    scope.clear_scope()
    shop.reset()


def get(base, path):
    return {"method": "GET", "url": base + path, "headers": {}, "body": ""}


# --- race_condition ----------------------------------------------------------

def race(base, endpoint, history="/history", **kw):
    return verifier.verify("race_condition", get(base, endpoint),
                           state_request=get(base, history) if history else None,
                           state_marker="SAVE10" if history else "", **kw)


@pytest.mark.parametrize("endpoint", ["/redeem/safe", "/redeem/racy"])
def test_race_replies_alone_never_confirm(base, endpoint):
    v = race(base, endpoint, history=None)
    assert v.verdict == "INCONCLUSIVE" and "state_request" in v.detail, v.to_text()


def test_race_locked_endpoint_is_not_confirmed(base):
    v = race(base, "/redeem/safe")
    assert v.verdict == "UNCONFIRMED", v.to_text()
    assert shop.redeemed == ["SAVE10"]


def test_race_overshoot_in_the_state_confirms(base):
    v = race(base, "/redeem/racy")
    assert v.verdict == "CONFIRMED" and v.verification_id, v.to_text()
    assert len(shop.redeemed) == 10        # and the follow-up control added nothing


def test_race_confirms_through_the_tool(base):
    host = base.removeprefix("http://")
    out = verify_finding(claim="race_condition", url=f"{base}/redeem/racy",
                         state_request=f"GET /history HTTP/1.1\nHost: {host}", state_marker="SAVE10")
    assert out.startswith("[CONFIRMED]"), out


def test_race_with_no_limit_at_all_is_not_a_race(base):
    v = race(base, "/redeem/unlimited")
    assert v.verdict == "INCONCLUSIVE" and "missing limit" in v.detail, v.to_text()


def test_race_marker_that_counts_attempts_does_not_confirm(base):
    v = race(base, "/redeem/safe", history="/history/attempts")
    assert v.verdict == "INCONCLUSIVE" and "attempts" in v.detail, v.to_text()


def test_race_marker_named_twice_per_action_does_not_confirm(base):
    v = race(base, "/redeem/safe", history="/history/verbose")
    assert v.verdict == "INCONCLUSIVE" and "more than once" in v.detail, v.to_text()


def test_race_uniform_replies_and_a_doubled_marker_do_not_confirm(base):
    v = race(base, "/redeem/quiet", history="/history/verbose")
    assert v.verdict == "INCONCLUSIVE" and "by hand" in v.detail, v.to_text()
    assert shop.redeemed == ["SAVE10"]


def test_race_refusals_in_two_wordings_and_a_doubled_marker_do_not_confirm(base):
    v = race(base, "/redeem/busy", history="/history/verbose")
    assert v.verdict == "INCONCLUSIVE" and "worded differently" in v.detail, v.to_text()
    assert shop.redeemed == ["SAVE10"]


def test_race_one_odd_refusal_and_a_doubled_marker_do_not_confirm(base):
    v = race(base, "/redeem/one-busy", history="/history/verbose")
    assert v.verdict == "INCONCLUSIVE" and "worded differently" in v.detail, v.to_text()
    assert shop.redeemed == ["SAVE10"]


def test_race_confirms_although_every_success_has_its_own_reference(base):
    v = race(base, "/redeem/racy-reference")
    assert v.verdict == "CONFIRMED", v.to_text()


@pytest.mark.parametrize("kw", [{"state_marker": "SAVE10"}, {"state_request": "history"}])
def test_race_half_a_state_check_sends_nothing(base, kw):
    if "state_request" in kw:
        kw = {"state_request": get(base, "/history")}
    v = verifier.verify("race_condition", get(base, "/redeem/safe"), **kw)
    assert v.verdict == "ERROR" and not shop.hits, v.to_text()


def test_race_unreadable_state_does_not_use_up_the_action(base):
    v = race(base, "/redeem/racy", history="/nowhere")
    assert v.verdict == "INCONCLUSIVE" and shop.redeemed == [], v.to_text()


# --- business_logic ----------------------------------------------------------

def tamper(base, endpoint, marker="", read=False):
    return verifier.verify("business_logic", get(base, endpoint + "?price=100"), point="price", value="7",
                           state_request=get(base, "/orders") if read else None, state_marker=marker)


@pytest.mark.parametrize("endpoint", ["/cart/safe", "/cart/trusting"])
def test_business_logic_echo_alone_never_confirms(base, endpoint):
    v = tamper(base, endpoint)
    assert v.verdict == "INCONCLUSIVE" and "by hand" in v.detail, v.to_text()


@pytest.mark.parametrize("marker", ['"submitted_price": "7"', "submitted_price", "charged"])
def test_business_logic_reply_marker_that_is_only_the_input_does_not_confirm(base, marker):
    assert tamper(base, "/cart/safe", marker).verdict == "INCONCLUSIVE"


@pytest.mark.parametrize("marker", ["1,000.00", "1 000", "1.000,00", "$10.00", "Total: $100,000",
                                    "1&nbsp;000", "Sum 1&#160;000"])
def test_business_logic_reformatted_echo_does_not_confirm(base, marker):
    v = verifier.verify("business_logic", get(base, "/cart/formatting?price=100"), point="price", value="1000",
                        state_marker=marker)
    assert v.verdict == "INCONCLUSIVE" and "your own input" in v.to_text(), v.to_text()


@pytest.mark.parametrize("marker", ["accept -$5.00", "-500 cents"])
def test_business_logic_negative_amount_printed_back_does_not_confirm(base, marker):
    v = verifier.verify("business_logic", get(base, "/cart/refusing?price=100"), point="price", value="-5",
                        state_marker=marker)
    assert v.verdict == "INCONCLUSIVE" and "your own input" in v.to_text(), v.to_text()


def test_business_logic_value_worked_out_by_the_server_confirms(base):
    v = tamper(base, "/cart/trusting", marker='"charged": 21')
    assert v.verdict == "CONFIRMED" and v.verification_id, v.to_text()


def test_business_logic_read_back_confirms_only_the_trusting_cart(base):
    v = tamper(base, "/cart/trusting", marker='"charged": 21', read=True)
    assert v.verdict == "CONFIRMED" and v.technique == "state read-back", v.to_text()
    shop.reset()
    assert tamper(base, "/cart/safe", marker='"charged": 7', read=True).verdict == "INCONCLUSIVE"


def test_business_logic_marker_already_in_the_state_sends_nothing(base):
    shop.orders.append(21)
    v = tamper(base, "/cart/trusting", marker='"charged": 21', read=True)
    assert v.verdict == "INCONCLUSIVE" and shop.orders == [21], v.to_text()


def test_business_logic_marker_the_normal_request_produces_does_not_confirm(base):
    v = tamper(base, "/cart/trusting", marker='"charged"', read=True)
    assert v.verdict == "INCONCLUSIVE" and "normal request" in v.detail, v.to_text()


def test_business_logic_state_read_without_a_marker_sends_nothing(base):
    v = tamper(base, "/cart/trusting", read=True)
    assert v.verdict == "ERROR" and not shop.hits, v.to_text()


def test_a_state_read_that_fails_afterwards_says_the_requests_went_out(base):
    v = race(base, "/redeem/racy", history="/history/breaks")
    assert v.verdict == "INCONCLUSIVE" and "after the burst" in v.detail, v.to_text()
    v = verifier.verify("business_logic", get(base, "/cart/trusting?price=100"), point="price", value="7",
                        state_request=get(base, "/orders/breaks"), state_marker='"charged": 21')
    assert v.verdict == "INCONCLUSIVE" and "was sent" in v.detail, v.to_text()


# --- idor --------------------------------------------------------------------

def idor(base, endpoint, marker, control=True):
    return verifier.verify("idor", get(base, f"{endpoint}?email={VICTIM['email']}"), victim_marker=marker,
                           control_request=get(base, f"{endpoint}?email={OWN['email']}") if control else None)


@pytest.mark.parametrize("endpoint", ["/profile/safe", "/profile/leaky"])
def test_idor_marker_the_request_carried_never_confirms(base, endpoint):
    v = idor(base, endpoint, VICTIM["email"])
    assert v.verdict == "INCONCLUSIVE" and "by hand" in v.detail, v.to_text()


def test_idor_leaked_datum_confirms(base):
    v = idor(base, "/profile/leaky", VICTIM["phone"])
    assert v.verdict == "CONFIRMED" and v.verification_id, v.to_text()
    assert idor(base, "/profile/safe", VICTIM["phone"]).verdict == "UNCONFIRMED"


def test_idor_without_a_control_is_inconclusive(base):
    assert idor(base, "/profile/leaky", VICTIM["phone"], control=False).verdict == "INCONCLUSIVE"


def test_idor_with_a_control_that_returns_nothing_is_inconclusive(base):
    v = verifier.verify("idor", get(base, f"/profile/leaky?email={VICTIM['email']}"),
                        control_request=get(base, "/nowhere"), victim_marker=VICTIM["phone"])
    assert v.verdict == "INCONCLUSIVE", v.to_text()


def account(base, endpoint, marker):
    return verifier.verify("idor", get(base, endpoint + "?id=1000"), victim_marker=marker,
                           control_request=get(base, endpoint + "?id=1002"))


@pytest.mark.parametrize("marker", ["1,000", "Account 1,000"])
def test_idor_reformatted_id_never_confirms(base, marker):
    v = account(base, "/account/safe", marker)
    assert v.verdict == "INCONCLUSIVE", v.to_text()


@pytest.mark.parametrize("marker", ["1&nbsp;000", "Account 1&nbsp;000"])
def test_idor_id_reformatted_with_an_html_entity_never_confirms(base, marker):
    v = account(base, "/account/html", marker)
    assert v.verdict == "INCONCLUSIVE", v.to_text()


@pytest.mark.parametrize("marker", ["Account 1,000 of 5,000", "page 1000"])
def test_idor_asked_id_next_to_another_number_never_confirms(base, marker):
    v = account(base, "/account/counted", marker)
    assert v.verdict == "INCONCLUSIVE", v.to_text()


@pytest.mark.parametrize("marker", ["+1 555 0100", "Phone +1 555 0100", "1990-01-12", "born 1990-01-12",
                                    "Account 1,000, opened 2024-03-05"])
def test_idor_datum_confirms_although_the_request_has_one_of_its_digits(base, marker):   # the 1 of /api/v1
    v = account(base, "/api/v1/people", marker)
    assert v.verdict == "CONFIRMED", v.to_text()


def test_idor_datum_without_the_asked_id_still_confirms(base):
    assert account(base, "/account/leaky", VICTIM["phone"]).verdict == "CONFIRMED"


@pytest.mark.parametrize("request_", [
    {"url": "http://t/p?email=victim%40x.example"},
    {"url": "http://t/p?email=victim%2540x.example"},                        # encoded twice
    {"url": "http://t/p?email=VICTIM@X.EXAMPLE"},
    {"url": "http://t/p?ref=" + base64.urlsafe_b64encode(b"victim@x.example").decode().rstrip("=")},
    {"body": "email=victim%40x.example"},
    {"body": '{"email": "victim\\u0040x.example"}'},
    {"headers": {"X-Lookup": "victim@x.example"}},
])
def test_what_the_request_carried_is_recognised_in_any_encoding(request_):
    request = {"method": "GET", "url": "http://t/p", "headers": {}, "body": "", **request_}
    assert verifier._from_request("victim@x.example", request)


def test_what_the_request_did_not_carry_is_not_claimed():
    request = {"method": "GET", "url": "http://t/p?id=1002", "headers": {"Authorization": "Bearer abc.def"},
               "body": '{"email": "me@x.example"}'}
    assert not verifier._from_request("victim@x.example", request)
    assert not verifier._from_request("22 Fake Street", request)
    assert not verifier._from_request("22 Fake Street", {**request, "url": "http://t/p?id=22"})
    assert not verifier._from_request("4,500.00", request)


def test_a_long_list_of_numbers_in_the_request_is_read_without_failing():
    request = {"url": "http://t/p", "headers": {}, "body": "[" + ", ".join(["7"] * 9000) + "," + "9" * 9000 + "]"}
    assert not verifier._from_request("4,500.00", request)


# --- path_traversal ----------------------------------------------------------

def view(base, endpoint, value, marker):
    return verifier.verify("path_traversal", get(base, endpoint + "?file=a.txt"), point="file", value=value,
                           victim_marker=marker)


@pytest.mark.parametrize("value, marker", [("../secret.txt", "secret"), ("../FLAG{planted_by_me}", "")])
def test_path_traversal_echoed_payload_is_not_a_file_read(base, value, marker):
    v = view(base, "/view/safe", value, marker)
    assert v.verdict == "INCONCLUSIVE", v.to_text()


def test_path_traversal_real_read_still_confirms(base):
    v = view(base, "/view/leaky", "../secret.txt", "project-orchid")
    assert v.verdict == "CONFIRMED", v.to_text()
