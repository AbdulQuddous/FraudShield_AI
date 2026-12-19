"""Use reviewed bilingual advice so untrusted model prose cannot direct users."""

from utils.models import ScanState

ACTIONS = {
    "credentials": (
        "Keep passwords and one-time codes private. If shared, change the password in the official app and sign out other sessions.",
        "پاس ورڈ اور یک وقتی کوڈ کسی کو نہ بتائیں۔ اگر بتا چکے ہیں تو اصل ایپ میں پاس ورڈ بدلیں اور دوسرے سیشن بند کریں۔",
    ),
    "job_fee": (
        "Do not pay to secure a job. Check the vacancy on the employer’s careers page and call their published office number.",
        "نوکری حاصل کرنے کے لیے رقم نہ دیں۔ ادارے کی اپنی ویب سائٹ پر آسامی دیکھیں اور اس کے شائع کردہ نمبر پر رابطہ کریں۔",
    ),
    "payment": (
        "Pause the transfer. If money was sent, contact your bank or wallet provider immediately through its official app.",
        "رقم منتقل نہ کریں۔ اگر بھیج چکے ہیں تو فوراً اپنے بینک یا والیٹ کی اصل ایپ کے ذریعے رابطہ کریں۔",
    ),
    "identity": (
        "Do not send ID photos or card details. Ask the organization directly why the information is needed.",
        "شناختی کارڈ کی تصویر یا بینک کارڈ کی تفصیل نہ بھیجیں۔ متعلقہ ادارے سے براہِ راست وجہ پوچھیں۔",
    ),
    "remote_access": (
        "Decline screen sharing. If access was granted, disconnect the device and seek trusted technical support.",
        "اسکرین شیئر نہ کریں۔ اگر رسائی دے چکے ہیں تو انٹرنیٹ منقطع کریں اور قابلِ اعتماد ماہر سے مدد لیں۔",
    ),
    "reward": (
        "Do not pay a fee to claim a prize. Verify any promotion through the organizer’s official channels.",
        "انعام لینے کے لیے فیس نہ دیں۔ پیشکش کی تصدیق منتظم کے سرکاری ذرائع سے کریں۔",
    ),
    "url": (
        "Leave the link unopened. Use a saved bookmark or the organization’s official app instead.",
        "لنک نہ کھولیں۔ اپنا محفوظ کردہ بک مارک یا ادارے کی اصل ایپ استعمال کریں۔",
    ),
    "pressure": (
        "Stop before the deadline. Ask someone you trust to review the request with you.",
        "جلد بازی نہ کریں۔ کسی قابلِ اعتماد شخص کے ساتھ اس درخواست کا جائزہ لیں۔",
    ),
    "verify": (
        "Verify the sender through a number you already trust. Avoid contact details supplied in the message.",
        "بھیجنے والے کی تصدیق پہلے سے معلوم معتبر نمبر پر کریں۔ پیغام میں دیا گیا نمبر استعمال نہ کریں۔",
    ),
    "report": (
        "If the request is suspicious, use the platform’s report and block controls.",
        "اگر درخواست مشکوک ہو تو متعلقہ ایپ میں رپورٹ اور بلاک کے اختیارات استعمال کریں۔",
    ),
}


def recommend(state: ScanState):
    keys = {item.key for item in state["indicators"]}
    if state["links"] or "malicious_link" in keys:
        keys.add("url")
    if "secrecy" in keys:
        keys.add("pressure")
    keys.update({"verify", "report"})
    index = int(state["language"] == "Urdu")
    return {
        "recommendations": [pair[index] for key, pair in ACTIONS.items() if key in keys]
    }
