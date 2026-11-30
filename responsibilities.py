"""Warehouse scope rules for full-state saves used by assets and custody."""
from collections import Counter
import json


class WarehouseScopeError(Exception):
    pass


def check_warehouse_delta(old, new, warehouse):
    if not warehouse:
        return
    old = old or {}
    before = old.get("entries", [])
    after = new.get("entries", [])
    if after[:len(before)] != before or any(
        row[4] != warehouse or row[3] not in ("تسليم عهدة", "استلام عهدة")
        for row in after[len(before):]
    ):
        raise WarehouseScopeError("الحركات لازم تكون على مخزنك. استخدم إذن التحويل للتحويل لمخزن آخر.")
    old_assets = {row["code"]: row for row in old.get("assets", [])}
    new_assets = {row["code"]: row for row in new.get("assets", [])}
    for code in old_assets.keys() | new_assets.keys():
        previous, updated = old_assets.get(code), new_assets.get(code)
        if previous != updated and any(row and row["wh"] != warehouse for row in (previous, updated)):
            raise WarehouseScopeError("الأصل لازم يكون تابع لمخزنك.")
    for key in ("custody", "assetLog"):
        existing = Counter(json.dumps(row, sort_keys=True) for row in old.get(key, []))
        proposed = Counter(json.dumps(row, sort_keys=True) for row in new.get(key, []))
        if existing - proposed:
            raise WarehouseScopeError("تعديل السجلات السابقة غير مسموح لهذا الحساب.")
        for encoded in proposed - existing:
            row = json.loads(encoded)
            wh = row.get("wh") if key == "custody" else (new_assets.get(row["code"]) or {}).get("wh")
            if wh != warehouse or (key == "custody" and row.get("ctype") == "أصل"
                                     and (new_assets.get(row["code"]) or {}).get("wh") != warehouse):
                raise WarehouseScopeError("العهدة أو حركة الأصل لازم تكون تابعة لمخزنك.")


def check_main_warehouse_registration(old, new):
    old = old or {}
    previous_codes = {str(row["code"]).strip().casefold() for row in old.get("assets", [])}
    if any(row.get("wh") != "M" and str(row["code"]).strip().casefold() not in previous_codes
           for row in new.get("assets", [])):
        raise WarehouseScopeError("تسجيل الأصول الجديدة لحساب user00 متاح في المخزن الرئيسي فقط.")

    def permit_entries(state):
        return [row for row in state.get("entries", [])
                if row[3] not in ("تسليم عهدة", "استلام عهدة")
                and not (row[3] == "رصيد افتتاحي" and str(row[2]).startswith("IMP-"))]

    if permit_entries(old) != permit_entries(new):
        raise WarehouseScopeError("سجّل الأذون من شاشة تسجيل إذن مخزني. المصدر لازم يكون المخزن الرئيسي.")
