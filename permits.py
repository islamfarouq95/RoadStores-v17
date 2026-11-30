"""Validate and post a complete warehouse permit against the current ledger."""
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import re

DEFAULT_PROJECT = "طريق اوبارى غات"
KINDS = {"إضافة", "صرف", "تحويل", "ارتجاع مخزن", "رصيد افتتاحي"}
DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
PRECISION = Decimal("0.001")


class PermitError(Exception):
    def __init__(self, message, field="", line=None):
        super().__init__(message)
        self.field = field
        self.line = line


def rounded(value):
    return value.quantize(PRECISION, rounding=ROUND_HALF_UP)


def number(value):
    try:
        result = Decimal(str(value))
        if result.is_finite() and 0 <= result <= 10**12 and rounded(result) == result:
            return result
    except (InvalidOperation, ValueError):
        pass
    return None


def sequence(ref):
    match = re.fullmatch(r"(.*?)([0-9]+)", str(ref).strip().upper().translate(DIGITS))
    return (match[1], int(match[2])) if match else None


def apply_permit(state, request, warehouse_settings, catalog_codes):
    kind, source, target, movement_date, ref, order, supplier, party, project = (
        str(request.get(key) or "").strip()
        for key in ("kind", "from", "to", "date", "number", "order", "supplier", "party", "project")
    )
    if kind not in KINDS:
        raise PermitError("اختار نوع الإذن.", "kind")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", movement_date):
        raise PermitError("تاريخ الحركة غير صحيح.", "date")
    try:
        date.fromisoformat(movement_date)
    except ValueError as error:
        raise PermitError("تاريخ الحركة غير صحيح.", "date") from error
    if not ref or len(ref) > 128:
        raise PermitError("اكتب رقم إذن صحيح.", "number")
    names, currencies = warehouse_settings["names"], warehouse_settings["currencies"]
    if source not in names:
        raise PermitError("اختار مخزن موجود.", "from")
    if kind == "تحويل":
        if target == source or target not in names:
            raise PermitError("اختار مخزن وجهة مختلف وموجود.", "to")
        if currencies.get(source) != currencies.get(target):
            raise PermitError("اختار مخزن بنفس العملة عشان التحويل.", "to")
        if project not in {*state.get("projects", []), DEFAULT_PROJECT}:
            raise PermitError("اختار مشروع من القائمة المعتمدة.", "project")
    else:
        project = DEFAULT_PROJECT
    if kind == "إضافة":
        if supplier not in {*state.get("suppliers", []), "Petty Cash"}:
            raise PermitError("اختار مورد من القائمة المعتمدة.", "supplier")
        if not order:
            raise PermitError("اكتب رقم أمر التوريد.", "order")
        party = supplier
    elif kind == "صرف":
        if not party:
            raise PermitError("اكتب جهة الصرف أو المستلم.", "party")
    else:
        party = ""

    entries = state.get("entries", [])
    year = movement_date[:4]
    key = "|".join((kind, source, year, ref))
    permits = state.get("permits")
    if permits is None:
        permits = list(dict.fromkeys("|".join((r[3], r[4], r[1][:4], r[2]))
                       for r in entries if r[3] != "تحويل" or r[8] < 0))
    if key in permits:
        raise PermitError("رقم الإذن مستخدم لنفس النوع والمخزن والسنة.", "number")
    current_sequence = sequence(ref)
    for row in entries:
        if row[3] != kind or row[1][:4] != year:
            continue
        existing = sequence(row[2])
        if row[4] == source and (kind != "تحويل" or row[8] < 0) and row[2] == ref:
            raise PermitError("رقم الإذن مستخدم لنفس النوع والمخزن والسنة.", "number")
        if current_sequence and existing and current_sequence[0] == existing[0]:
            if (current_sequence[1] - existing[1]) * ((movement_date > row[1]) - (movement_date < row[1])) < 0:
                raise PermitError(f"تاريخ الحركة مش متوافق مع ترتيب الأذون. راجع إذن {row[2]} بتاريخ {row[1]}.", "date")

    lines = request.get("lines")
    if not isinstance(lines, list) or not 1 <= len(lines) <= 500:
        raise PermitError("أضف بنود صحيحة للإذن.")
    available_codes = catalog_codes | set(dict(state.get("items", [])))
    latest = {(row[0], row[4]): row for row in entries}
    pending = []
    recorded = date.today().isoformat()

    def move(code, warehouse, qty, value):
        previous = latest.get((code, warehouse))
        if previous and movement_date < previous[1]:
            raise PermitError("التاريخ أقدم من آخر حركة للصنف في المخزن.", "date")
        balance = Decimal(str(previous[10])) if previous else Decimal(0)
        cost = Decimal(str(previous[11])) if previous else Decimal(0)
        row = [code, movement_date, ref, kind, warehouse, order, party, project,
               float(qty), float(value), float(rounded(balance+qty)), float(rounded(cost+value)), recorded]
        pending.append(row)
        latest[code, warehouse] = row

    for index, line in enumerate(lines):
        if not isinstance(line, dict) or line.get("item") not in available_codes:
            raise PermitError("اختار صنف موجود في الدليل.", "item", index)
        code = line["item"]
        qty = number(line.get("qty"))
        if qty is None or not qty:
            raise PermitError("أدخل كمية صحيحة أكبر من صفر.", "qty", index)
        previous = latest.get((code, source))
        if kind in {"إضافة", "رصيد افتتاحي"}:
            if kind == "رصيد افتتاحي" and previous:
                raise PermitError("الصنف له حركة سابقة في المخزن.", "item", index)
            price = number(line.get("price"))
            if price is None:
                raise PermitError("راجع سعر الوحدة.", "price", index)
            move(code, source, qty, rounded(qty * price))
        elif kind == "ارتجاع مخزن":
            history = [r for r in entries + pending if r[0] == code and r[4] == source and r[1] <= movement_date]
            issued = [r for r in history if r[3] == "صرف" and r[8] < 0]
            free = -sum(Decimal(str(r[8])) for r in issued) - sum(
                Decimal(str(r[8])) for r in history if r[3] == kind)
            if qty > free:
                raise PermitError(f"الكمية المتاحة للارتجاع للصنف {code}: {max(free, 0):,.3f}.", "qty", index)
            need, value = qty, Decimal(0)
            for row in reversed(issued):
                supplied = -Decimal(str(row[8]))
                take = min(need, supplied)
                value += take * (-Decimal(str(row[9])) / supplied)
                need -= take
                if not need:
                    break
            move(code, source, qty, rounded(value))
        else:
            available = Decimal(str(previous[10])) if previous else Decimal(0)
            if qty > available:
                raise PermitError(f"الرصيد المتاح للصنف {code}: {available:,.3f}.", "qty", index)
            value = rounded(qty * Decimal(str(previous[11])) / available)
            move(code, source, -qty, -value)
            if kind == "تحويل":
                move(code, target, qty, value)
    return {**state, "entries": entries + pending, "permits": permits + [key]}
