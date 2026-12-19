from utils.models import Report


def download(report: Report) -> bytes:
    return report.model_dump_json(indent=2).encode("utf-8")
