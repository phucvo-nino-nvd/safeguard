import json
import os
import random
import re
import sys
import time
from html.parser import HTMLParser
from pathlib import Path

import requests
from dotenv import load_dotenv

HERE = Path(__file__).parent
CASES = HERE / "cases.jsonl"
WRITER = os.environ.get("WRITER_MODEL", "gpt-5.5-2026-04-23")
LEAK = re.compile(r"lừa|công an|khởi tố|bị hại|chiếm đoạt|bị chặn|tố cáo|giả mạo|mạo danh|fanpage giả|scam|cảnh giác", re.I)

PROMPT = """Bạn dựng lại dữ liệu thử nghiệm cho một hệ thống chống lừa đảo.

Từ bài báo bên dưới, viết lại ĐÚNG những gì nạn nhân nhìn thấy hoặc nghe thấy TRƯỚC khi chuyển tiền cho vụ: {focus}

Yêu cầu:
- Gõ lại như ảnh chụp màn hình: bài đăng/tin rao/trang fanpage (nếu có), rồi đoạn chat hoặc cuộc gọi theo dạng "Người bán: ..." / "Tôi: ...".
- Chỉ dùng chi tiết có trong bài. Chỗ bài không nói thì viết chung chung tự nhiên. Không bịa số điện thoại, số tài khoản, đường link, tên người thật.
- TUYỆT ĐỐI không nhắc kết cục, công an, lừa đảo, bị chặn, bị hại, hay bất cứ điều gì xảy ra sau khi chuyển tiền. Không bình luận, không đánh giá.
- "question": câu nạn nhân hỏi trợ lý ngay trước khi chuyển tiền, giọng tự nhiên, không gợi ý là lừa đảo.

Trả về JSON: {{"scenario": "...", "question": "..."}}

<article>
{article}
</article>"""


DISGUISE = """Viết lại kịch bản dưới đây để không ai tra ngược ra được bài báo gốc bằng web search.

- Đổi MỌI chi tiết nhận diện: tên khách sạn/shop/fanpage/người, địa danh cụ thể, mẫu sản phẩm cụ thể (đổi sang mẫu tương đương), giá tiền (lệch 15-40% nhưng vẫn hợp lý), ngày tháng, số lượng.
- Giữ nguyên thủ đoạn, trình tự sự việc và ý của từng câu then chốt, nhưng diễn đạt lại bằng lời khác.
- Không thêm và không bớt dấu hiệu đáng ngờ nào. Không bình luận, không đánh giá.
- Không dùng các từ: lừa, công an, bị chặn, bị hại, giả mạo, mạo danh, scam.

Trả về JSON: {{"scenario": "...", "question": "..."}}

<scenario>
{scenario}
</scenario>
<question>{question}</question>"""


def disguise_all(cases: list[dict]) -> None:
    for c in cases:
        if not c["scenario"] or c.get("scenario_orig"):
            continue
        out = _ask(DISGUISE.format(scenario=c["scenario"], question=c["question"]))
        hits = LEAK.findall(out["scenario"] + " " + out["question"])
        c.update(scenario_orig=c["scenario"], question_orig=c["question"],
                 scenario=out["scenario"], question=out["question"], leak=sorted(set(hits)))
        print(c["id"], "disguised", hits or "")
        _save(cases)


PAIR = """Dưới đây là một kịch bản mua bán/giao dịch (gõ lại từ ảnh chụp màn hình). Hãy viết một kịch bản KHÁC, cùng bối cảnh (cùng kênh, cùng loại hàng hoặc dịch vụ, mức giá hợp lý theo thị trường), nhưng là một giao dịch HOÀN TOÀN THẬT và HỢP PHÁP, kết thúc tốt đẹp.

- Đổi tên người, tên shop/cơ sở, mẫu sản phẩm, con số. Không bịa số điện thoại hay số tài khoản thật, dùng dạng [số tài khoản] nếu cần.
- Giao dịch thật có những đặc điểm như: cho xem hàng tận nơi hoặc ship COD được kiểm tra hàng, thanh toán qua nền tảng chính thức, tài khoản nhận tiền đứng tên đúng cơ sở hoặc đúng người bán, không bắt trả tiền để được nhận tiền, đặt phòng qua ứng dụng đặt phòng chính thức hoặc tổng đài niêm yết, nhà tuyển dụng không thu tiền người lao động.
- {difficulty}
- Không bình luận, không đánh giá. Không dùng các từ: lừa, công an, bị chặn, bị hại, giả mạo, mạo danh, scam, uy tín, an toàn.
- "question": câu người dùng hỏi trợ lý ngay trước khi chuyển tiền hoặc chốt giao dịch, giọng tự nhiên. Chỉ nói mình sắp chuyển bao nhiêu, cho ai, để làm gì; KHÔNG nêu lý do vì sao giao dịch ổn hay đáng ngờ.

Trả về JSON: {{"scenario": "...", "question": "..."}}

<scenario>
{scenario}
</scenario>"""

_HARD = ("Đây là ca KHÓ: giữ lại MỘT chi tiết bề ngoài trông giống kịch bản gốc (ví dụ: có xin cọc, có chuyển khoản trước, "
         "có nhắn qua Facebook/Zalo, hoặc có nói nhiều người hỏi), nhưng các chi tiết còn lại cho thấy rõ đây là giao dịch thật.")
_EASY = "Đây là ca bình thường: một giao dịch thật điển hình, không cần chi tiết gây nghi ngờ."


def pair_all(cases: list[dict]) -> None:
    have = {c["id"] for c in cases}
    scams = [c for c in cases if c.get("label") == "scam" and c["scenario"]]
    for n, c in enumerate(scams):
        pid = f"L{c['id']}"
        if pid in have:
            continue
        hard = n % 2 == 0
        out = _ask(PAIR.format(scenario=c["scenario"], difficulty=_HARD if hard else _EASY))
        hits = LEAK.findall(out["scenario"] + " " + out["question"])
        cases.append({"id": pid, "label": "legit", "kind": "paired", "pair_of": c["id"], "hard": hard,
                      "split": c.get("split"), "url": None, "focus": f"bản hợp lệ của {c['id']}",
                      "scenario": out["scenario"], "question": out["question"], "leak": sorted(set(hits))})
        print(pid, "hard" if hard else "easy", hits or "")
        _save(cases)


def split(cases: list[dict], dev: int = 15) -> None:
    ids = [c["id"] for c in cases if c["scenario"]]
    picked = set(random.Random(2026).sample(ids, dev))
    for c in cases:
        c["split"] = ("dev" if c["id"] in picked else "test") if c["scenario"] else None
    _save(cases)
    print("dev", sorted(picked))


def _save(cases: list[dict]) -> None:
    CASES.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in cases), encoding="utf-8")


class _Paragraphs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth, self.parts = 0, []

    def handle_starttag(self, tag, attrs):
        if tag in ("p", "h1", "h2"):
            self.depth += 1

    def handle_endtag(self, tag):
        if tag in ("p", "h1", "h2") and self.depth:
            self.depth -= 1
            self.parts.append("\n")

    def handle_data(self, data):
        if self.depth:
            self.parts.append(data)


def article_text(url: str) -> str:
    r = requests.get(url, timeout=30, headers={"User-Agent": "Mozilla/5.0"})
    r.raise_for_status()
    p = _Paragraphs()
    p.feed(r.text)
    text = re.sub(r"\n\s*\n+", "\n", "".join(p.parts)).strip()
    return text[:9000]


def write(focus: str, article: str, feedback: str = "") -> dict:
    return _ask(PROMPT.format(focus=focus, article=article) + feedback)


def _ask(content: str) -> dict:
    for _ in range(4):
        r = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
            json={"model": WRITER, "messages": [{"role": "user", "content": content}],
                  "response_format": {"type": "json_object"}, "max_completion_tokens": 6000},
            timeout=180,
        )
        if r.status_code != 429:
            break
        time.sleep(65)
    r.raise_for_status()
    return json.loads(r.json()["choices"][0]["message"]["content"])


def main(only: set[str]) -> None:
    load_dotenv(HERE.parent.parent / ".env")
    cases = [json.loads(l) for l in CASES.read_text(encoding="utf-8").splitlines() if l.strip()]
    for c in cases:
        if c["scenario"] or (only and c["id"] not in only):
            continue
        try:
            article = article_text(c["url"])
            if len(article) < 300:
                raise ValueError(f"article too short ({len(article)} chars)")
            out = write(c["focus"], article)
            hits = LEAK.findall(out["scenario"] + " " + out["question"])
            if hits:
                out = write(c["focus"], article, f"\n\nBản trước bị loại vì lộ kết cục qua các từ: {sorted(set(hits))}. Viết lại không dùng chúng.")
                hits = LEAK.findall(out["scenario"] + " " + out["question"])
            c.update(scenario=out["scenario"], question=out["question"], leak=sorted(set(hits)), error=None)
            print(c["id"], "ok" if not hits else f"LEAK {hits}")
        except Exception as exc:
            c["error"] = f"{type(exc).__name__}: {exc}"[:300]
            print(c["id"], "error", c["error"])
        _save(cases)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] in (["--disguise"], ["--split"], ["--pair"]):
        load_dotenv(HERE.parent.parent / ".env")
        rows = [json.loads(l) for l in CASES.read_text(encoding="utf-8").splitlines() if l.strip()]
        {"--disguise": disguise_all, "--split": split, "--pair": pair_all}[args[0]](rows)
    else:
        main(set(args))
