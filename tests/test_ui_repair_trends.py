from vstacklens.application.trend_view import forecast_date, integer_ticks, trend_attention


def test_projection_dates_and_integer_ticks_use_real_observations():
    points = [
        {"timestamp": "2026-10-01", "value": 52},
        {"timestamp": "2026-10-07", "value": 61},
        {"timestamp": "2026-10-22", "value": None},
    ]
    assert forecast_date(points, {"days": 95}).date().isoformat() == "2027-01-10"
    assert forecast_date(points, {"days": None}) is None
    assert integer_ticks([61, 90], percent=True) == [0, 25, 50, 75, 100]
    assert integer_ticks([14, 17]) == [0, 5, 10, 15, 20]


def test_attention_uses_shared_storage_once_and_ignores_unreachable_thresholds():
    def store(name, hosts):
        return {"object_name": name, "properties": {"attached_host_count": hosts, "used_percent": 40}}

    model = {
        "stores": [store("共享", 2), store("本地", 1), store("平稳", 4)],
        "forecasts": [
            {"kind": "storage", "target": name, "threshold": threshold, "forecast": {"days": days}}
            for name, threshold, days in [("共享", 90, 60), ("共享", 75, 35), ("本地", 75, 5), ("平稳", 75, None)]
        ],
        "clusters": [{"name": "生产", "memory": {"percent": 94}}],
        "trends": [
            {"timestamp": "2026-09-01", "snapshot_vm_count": 14},
            {"timestamp": "2026-11-01", "snapshot_vm_count": 17},
        ],
        "certificates": [{"name": "主机", "days": 10}, {"name": "远期", "days": 500}],
    }
    rows = trend_attention(model)
    assert [row["target"] for row in rows] == ["生产", "nearest", "共享", "all"]
    assert rows[2]["value"] == "约 35 天后"
    assert rows[3]["value"] == "14 → 17 台"
    model["trends"].append({"timestamp": "2026-11-02", "snapshot_vm_count": None})
    assert not any(row["kind"] == "snapshots" for row in trend_attention(model))
    model["clusters"] *= 10
    assert len(trend_attention(model)) <= 6


def test_separate_trend_segments_are_stroked_with_only_a_translucent_area(qt_application_lifetime):
    from PySide6.QtGui import QColor
    from PySide6.QtWidgets import QLabel
    from vstacklens.desktop.theme import COLORS
    from vstacklens.desktop.ui_components import TrendCard

    points = [
        {"timestamp": f"2026-01-{day:02}", "value": value}
        for day, value in enumerate((50, None, 15, 90, 20), 1)
    ]
    card = TrendCard({"title": "内存", "value": 60.8214, "unit": "%", "points": points})
    try:
        assert "60.8%" in [item.text() for item in card.findChildren(QLabel)]
        plot = card.plot
        plot.resize(460, 180)
        image = plot.grab().toImage()
        scale = image.devicePixelRatio()
        assert [row["value"] for _, row in plot._hover] == [50, 15, 90, 20]
        last = [point for point, _ in plot._hover[-3:]]
        x = round(sum(point.x() for point in last) / 3 * scale)
        y = round(sum(point.y() for point in last) / 3 * scale)
        assert image.pixelColor(x, y).rgb() != QColor(COLORS["plot"]).rgb()
        assert plot.points == points
    finally:
        card.deleteLater()
