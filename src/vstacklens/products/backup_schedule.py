"""Evaluate captured backup plans without requesting or triggering a backup."""
from calendar import monthrange
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def duration(seconds):
    minutes = max(0, math.floor(seconds / 60))
    if minutes == 0:
        return "不足 1 分钟"
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    return " ".join(f"{quantity} {unit}" for quantity, unit in
                    ((days, "天"), (hours, "小时"), (minutes, "分钟")) if quantity)


def display_time(moment, zone):
    return moment.astimezone(zone).strftime("%Y-%m-%d %H:%M")


def aware(value, zone=None):
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            return moment.replace(tzinfo=zone) if zone else None
        return moment
    except (ValueError, TypeError):
        return None


def plan_zone(name):
    if not isinstance(name, str) or not name:
        raise ValueError("未取得备份计划时区，请在备份计划页面核对。")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError("备份计划时区无法确认，请在备份计划页面核对。") from None


@dataclass(frozen=True)
class BackupPlan:
    label: str
    zone: object
    interval: timedelta | None = None
    weekdays: tuple = ()
    hour: int = 0
    minute: int = 0
    months: int = 0
    start: datetime | None = None
    end: datetime | None = None
    note: str = ""

    def _month(self, index):
        total = self.start.year * 12 + self.start.month - 1 + index * self.months
        year, month = divmod(total, 12)
        if not 1 <= year <= 9999:
            raise ValueError("备份计划日期超出可计算范围。")
        return self.start.replace(year=year, month=month + 1,
                                  day=min(self.start.day, monthrange(year, month + 1)[1]))

    def _slot(self, reference, anchor):
        if self.interval is not None:
            delta = self.interval.total_seconds()
            index = math.floor((reference - anchor).total_seconds() / delta)
            if self.start is not None and index < 0:
                return None
            return anchor + index * self.interval
        if self.months:
            reference = reference.astimezone(self.zone)
            index = ((reference.year-self.start.year)*12 + reference.month-self.start.month) // self.months
            if index < 0:
                return None
            slot = self._month(index)
            if slot > reference:
                index -= 1
            return self._month(index) if index >= 0 else None
        local = reference.astimezone(self.zone)
        for offset in range(8):
            day = local.date() - timedelta(days=offset)
            if (day.weekday() + 1) % 7 not in self.weekdays:
                continue
            slot = datetime(day.year, day.month, day.day, self.hour, self.minute, tzinfo=self.zone)
            # Reject ambiguous or missing wall-clock times at a DST transition.
            if (slot.replace(fold=1).utcoffset() != slot.utcoffset()
                    or slot.astimezone(timezone.utc).astimezone(self.zone).replace(tzinfo=None) != slot.replace(tzinfo=None)):
                raise ValueError("备份计划遇到时钟调整，计划时刻需人工核对。")
            if slot <= reference:
                return slot
        return None

    def evaluate(self, now, success):
        result = {"plan": self.label, "latest_success": success.isoformat() if success else None,
                  "due_at": None, "grace_seconds": None, "overdue": False, "note": self.note}
        if not success:
            return result
        anchor = self.start or success
        reference = min(now, self.end) if self.end else now
        if self.interval is not None:
            seconds = self.interval.total_seconds()
            grace = max(3600.0, seconds / 2)
            if self.start is None:
                due = success + self.interval
            else:
                matured = now - timedelta(seconds=grace, microseconds=1)
                due = self._slot(min(reference, matured), anchor)
            result["grace_seconds"] = grace
        else:
            due = self._slot(reference, anchor)
            grace = None
            for _ in range(9):
                if due is None:
                    break
                previous = self._slot(due - timedelta(microseconds=1), anchor)
                if previous is None:
                    following = self._month(1) if self.months else due + timedelta(days=7)
                    gap = (following.astimezone(timezone.utc)-due.astimezone(timezone.utc)).total_seconds()
                else:
                    gap = (due.astimezone(timezone.utc)-previous.astimezone(timezone.utc)).total_seconds()
                grace = max(3600.0, gap / 2)
                if now > due.astimezone(timezone.utc) + timedelta(seconds=grace):
                    break
                due = previous
            else:
                due = None
        if due is not None:
            result.update(due_at=due.isoformat(), grace_seconds=grace,
                          overdue=bool(success < due and now > due.astimezone(timezone.utc) + timedelta(seconds=grace)))
        return result

    def describe(self, result, now, label="备份"):
        success = aware(result["latest_success"])
        recent = (f"最近一次成功 {display_time(success, ZoneInfo('Asia/Shanghai'))}（北京时间）" if success
                  else "最近一次成功时间未取得")
        text = f"{label}计划{self.label}，{recent}"
        if result["overdue"]:
            due = aware(result["due_at"])
            elapsed = (now-due).total_seconds()
            text += f"，已超过应完成时间 {duration(elapsed)}未见新的成功记录"
        elif result["due_at"]:
            text += "，已核对的计划周期未超期"
        if result["grace_seconds"] is not None:
            text += f"（含 {duration(result['grace_seconds'])} 余量）"
        return text + "。"


def nsx_plan(schedule, zone_name=None):
    kind = schedule.get("resource_type")
    if kind == "IntervalBackupSchedule":
        value = schedule.get("seconds_between_backups")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ValueError("备份计划间隔无效。")
        try:
            interval = timedelta(seconds=value)
        except OverflowError:
            raise ValueError("备份计划间隔超出可计算范围。") from None
        if interval.total_seconds() <= 0:
            raise ValueError("备份计划间隔无效。")
        return BackupPlan("每 " + duration(value), timezone.utc, interval=interval)
    if kind == "WeeklyBackupSchedule":
        days, hour, minute = schedule.get("days_of_week"), schedule.get("hour_of_day"), schedule.get("minute_of_day")
        if (not isinstance(days, list) or not days or any(type(day) is not int or not 0 <= day <= 6 for day in days)
                or type(hour) is not int or not 0 <= hour <= 23 or type(minute) is not int or not 0 <= minute <= 59):
            raise ValueError("未取得周备份的完整星期和时刻，请在备份计划页面核对。")
        zone = plan_zone(zone_name)
        weekdays = tuple(sorted(set(days)))
        labels = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"]
        day_text = "每天" if len(weekdays) == 7 else "每" + "、".join(labels[day] for day in weekdays)
        return BackupPlan(f"{day_text} {hour:02}:{minute:02}（设备时间）", zone,
                          weekdays=weekdays, hour=hour, minute=minute)
    raise ValueError("备份计划类型无法识别。")


def avi_plan(schedule):
    if schedule.get("run_mode") != "RUN_MODE_PERIODIC":
        raise ValueError("未能确认这是自动周期备份，请在备份计划页面核对。")
    frequency = schedule.get("frequency")
    if type(frequency) is not int or frequency <= 0:
        raise ValueError("未取得备份计划频率，请在备份计划页面核对。")
    units = {"SCHEDULER_FREQUENCY_UNIT_MIN": (60, "分钟"),
             "SCHEDULER_FREQUENCY_UNIT_HOUR": (3600, "小时"),
             "SCHEDULER_FREQUENCY_UNIT_DAY": (86400, "天"),
             "SCHEDULER_FREQUENCY_UNIT_WEEK": (604800, "周"),
             "SCHEDULER_FREQUENCY_UNIT_MONTH": (None, "月")}
    unit = units.get(schedule.get("frequency_unit"))
    if unit is None:
        raise ValueError("备份计划频率单位无法识别。")
    start = aware(schedule.get("start_date_time"))
    end = aware(schedule.get("end_date_time"))
    if schedule.get("end_date_time") and end is None:
        raise ValueError("备份计划结束时间未注明时区，无法判断计划期限。")
    if end and start and end < start:
        raise ValueError("备份计划起止时间无效。")
    label = f"每 {frequency} {unit[1]}"
    zone = start.tzinfo if start else timezone.utc
    note = ""
    if schedule.get("start_date_time") and not start:
        # Fixed durations can be checked against a verified successful backup
        # without guessing the clock phase of a timezone-less schedule.
        note = "计划开始时间缺少时区，当前按备份频率核对间隔，请在备份计划中核对开始时间和时区。"
    if unit[0] is None:
        if not start:
            raise ValueError("按月备份的开始时间或时区未取得，请在备份计划页面核对。")
        return BackupPlan(label, zone, months=frequency, start=start, end=end)
    seconds = frequency * unit[0]
    if start and frequency == 1 and unit[1] == "天":
        label = f"每天 {start:%H:%M}（计划时间）"
    return BackupPlan(label, zone, interval=timedelta(seconds=seconds), start=start, end=end, note=note)
