#!/usr/bin/env python3
"""Email the five highest-ranked relays and attach the full sweep results."""
import argparse
from html import escape
import os
from pathlib import Path
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from rank_data import UNKNOWN, bandwidth, clean_rows, read_rows


def make_message(rank_path, report_path, sender, recipient):
    rows = read_rows(rank_path, legacy=True)
    qualified = clean_rows(rows)
    top = qualified[:5]
    inconclusive = sum(row[-1] == UNKNOWN for row in rows)
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    summary = f"正常 {len(qualified)} / 缺测 {inconclusive} / 总计 {len(rows)}"
    msg = EmailMessage()
    msg["Subject"] = f"【TURN海选】Top{len(top)} + 全量排名 {now}（{summary}）"
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(f"{summary}\n生成时间 {now}（北京时间）\n完整结果见附件。")
    table = []
    for index, row in enumerate(top, 1):
        fields = (index, row[0], row[1], row[11], row[12], row[14], row[2], f"{bandwidth(row):.6g}", row[7], row[3])
        table.append("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in fields) + "</tr>")
    headers = "<tr><th>#</th><th>中继</th><th>出口 IP</th><th>国家</th><th>城市</th><th>运营商</th><th>延迟 s</th><th>带宽 MiB/s</th><th>风控值</th><th>Google 状态码</th></tr>"
    report = report_path.read_text(encoding="utf-8") if report_path.is_file() else ""
    msg.add_alternative(
        f"<h3>TURN 中继海选 Top{len(top)}</h3><p>{summary} · {now}（北京时间）</p>"
        f'<table border="1" cellpadding="6">{headers}{"".join(table)}</table>{report}'
        "<p>附件包含本轮的全部观测结果。</p>",
        subtype="html",
    )
    msg.add_attachment(rank_path.read_bytes(), maintype="text", subtype="csv", filename="rank.csv")
    return msg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rank", nargs="?", type=Path, default=Path("rank.csv"))
    parser.add_argument("--report", type=Path, default=Path("pruned_today.txt"))
    args = parser.parse_args()
    host, user, password = (os.environ.get(key) for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS"))
    if not (host and user and password):
        print("SMTP secrets not configured; skip email")
        return
    try:
        port = int(os.environ.get("SMTP_PORT") or "465")
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        parser.exit(1, "SMTP_PORT must be an integer in 1–65535\n")
    msg = make_message(args.rank, args.report, user, os.environ.get("MAIL_TO") or user)
    context = ssl.create_default_context()
    connection = (
        smtplib.SMTP_SSL(host, port, context=context, timeout=20)
        if port == 465 else smtplib.SMTP(host, port, timeout=20)
    )
    with connection as smtp:
        if port != 465:
            smtp.starttls(context=context)
        smtp.login(user, password)
        smtp.send_message(msg)
    print("Email sent")


if __name__ == "__main__":
    main()
