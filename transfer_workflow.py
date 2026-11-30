"""Request and approval rules for stock and fixed-asset transfers."""
from datetime import date
from permits import PermitError
from responsibilities import WarehouseScopeError


def transfer_rows(state):
    return [row for row in (state or {}).get("entries", []) if row[3] == "تحويل"]


def check_direct_transfers(old, new):
    if transfer_rows(old) != transfer_rows(new):
        raise WarehouseScopeError("التحويل بين المخازن لازم يتسجل من خلال Requests.")
    before = [row for row in (old or {}).get("assetLog", []) if row.get("kind") == "تحويل مخزني"]
    after = [row for row in new.get("assetLog", []) if row.get("kind") == "تحويل مخزني"]
    if before != after:
        raise WarehouseScopeError("سجل تحويلات الأصول بيتحدث من خلال Requests.")
    previous = {a["code"].strip().casefold(): a.get("wh") for a in (old or {}).get("assets", [])}
    for asset in new.get("assets", []):
        code = asset["code"].strip().casefold()
        if code in previous and previous[code] != asset.get("wh"):
            raise WarehouseScopeError("نقل الأصل لمخزن تاني لازم يتم بعد الموافقة في Requests.")


def visible_requests(state, identity):
    warehouse = identity[2]
    return {key: row for key, row in (state or {}).get("transferRequests", {}).items()
            if identity[0] == "user0" or warehouse in (row["source"], row["target"])}


def queue_transfer(state, key, kind, source, target, username, data, fingerprint):
    requests = state.get("transferRequests", {})
    for other in requests.values():
        if other["status"] != "pending" or other["kind"] != kind:
            continue
        if kind == "asset":
            duplicate = other["data"]["code"] == data["code"]
        else:
            existing = other["data"]
            duplicate = (other["source"], existing["date"][:4], existing["number"]) == (
                source, data["date"][:4], data["number"])
        if duplicate:
            raise PermitError("في طلب تحويل معلّق بالفعل لنفس الأصل أو الإذن.")
    row = {"kind": kind, "source": source, "target": target, "status": "pending",
           "createdBy": username, "createdOn": date.today().isoformat(),
           "data": data, "fingerprint": fingerprint}
    return {**state, "transferRequests": {**requests, key: row}}


def asset_transfer(state, data, warehouses):
    code, source, target = (str(data.get(k, "")).strip() for k in ("code", "from", "to"))
    asset = next((a for a in state.get("assets", []) if a["code"] == code), None)
    if not asset or asset.get("wh") != source:
        raise PermitError("الأصل مش موجود في المخزن المصدر حاليًا.")
    if not source or not target or source == target or not {source, target} <= warehouses.keys():
        raise PermitError("اختار مخزن وجهة مختلف وموجود.")
    place = str(data.get("place", "")).strip()
    status = str(data.get("status", "")).strip()
    places = state.get("assetPlaces", ["المشروع - الموقع الرئيسي", "قطاع ١", "قطاع ٢", "المخزن"])
    if place not in places or status not in ("عامل", "تحت الصيانة", "معطل", "خارج الخدمة"):
        raise PermitError("راجع مكان الأصل وحالته.")
    return asset, {"code": code, "from": source, "to": target, "place": place, "status": status}


def apply_asset_transfer(state, data, warehouses, key):
    asset, data = asset_transfer(state, data, warehouses)
    today = date.today().isoformat()
    source, target = data["from"], data["to"]
    log = {"code": asset["code"], "date": today, "kind": "تحويل مخزني",
           "detail": f"من {warehouses[source]} إلى {warehouses[target]}", "from": source,
           "to": target, "ref": key}
    updated = {**asset, "wh": target, "place": data["place"], "status": data["status"]}
    return {**state, "assets": [updated if a is asset else a for a in state["assets"]],
            "assetLog": [*state.get("assetLog", []), log]}
