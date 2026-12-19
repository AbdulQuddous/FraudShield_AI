"""CPU-only FLAN-T5 inference. No submitted data goes to the model host."""

import hashlib
import re
import tempfile
import threading
import time
from functools import lru_cache
from pathlib import Path

import requests

from services.ai_service import Unavailable
from utils.models import Analysis, Finding

BASE = "https://huggingface.co/Xenova/flan-t5-small/resolve/main/"
FILES = {
    "tokenizer.json": (
        "d7af4599a1914d04aaf44839418757f40ccca4c78033edeba369484978378335",
        2422164,
    ),
    "onnx/encoder_model_quantized.onnx": (
        "968ce399b8dcdfd4c36833db51e9f78f327f7272ee9e2777fc2b3c8693208e90",
        35759127,
    ),
    "onnx/decoder_model_quantized.onnx": (
        "7f090cbd1281a9c896a070b424ceb18df45da6e78d16895a14c72387708db216",
        58943318,
    ),
}
LOCK = threading.Lock()


def asset(name):
    digest, size = FILES[name]
    folder = Path.home() / ".cache" / "fraudshield"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / digest
    if target.is_file() and target.stat().st_size == size:
        with target.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() == digest:
                return str(target)
    for attempt in range(3):
        temp = None
        try:
            with requests.get(BASE + name, stream=True, timeout=(5, 30)) as response:
                response.raise_for_status()
                check = hashlib.sha256()
                with tempfile.NamedTemporaryFile(dir=folder, delete=False) as out:
                    temp = Path(out.name)
                    for chunk in response.iter_content(262144):
                        if out.tell() + len(chunk) > size:
                            raise Unavailable("Unexpected model file size.")
                        check.update(chunk)
                        out.write(chunk)
                if check.hexdigest() != digest:
                    raise Unavailable("Downloaded model failed its integrity check.")
                temp.replace(target)
                return str(target)
        except requests.RequestException:
            if attempt == 2:
                raise Unavailable(
                    "Model download failed. Retry when the server can reach Hugging Face."
                ) from None
            time.sleep(2**attempt)
        finally:
            if temp:
                temp.unlink(missing_ok=True)


@lru_cache(maxsize=1)
def load_model():
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tokenizer, encoder, decoder = map(asset, FILES)
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    options.enable_cpu_mem_arena = False

    def session(path):
        return ort.InferenceSession(path, options, providers=["CPUExecutionProvider"])

    return Tokenizer.from_file(tokenizer), session(encoder), session(decoder)


# Match candidate evidence first. A word alone never counts as a model finding.
QUESTIONS = {
    "credentials": (
        r"\b(otp|password|pin|passcode|verification code|security code)\b",
        "Is the message asking for a {cue}?",
    ),
    "payment": (
        r"\b(money|pay|fee|funds|transfer|cash|deposit|pkr|rupees|wire|payment)\b",
        "Is the message asking for money?",
    ),
    "pressure": (
        r"\b(now|immediately|urgent|hurry|minutes|today|deadline|expires|blocked|suspended)\b",
        "Is the message urgent?",
    ),
    "identity": (
        r"\b(passport|cnic|id card|bank details)\b",
        "Is the message requesting a {cue}?",
    ),
    "reward": (
        r"\b(prize|winner|lottery|reward|won)\b",
        "Is the message offering a prize?",
    ),
    "malicious_link": (
        r"\b(click|visit|tap|open|follow)\b",
        "Is the message asking you to click a link?",
    ),
}


def answer(model, text, question):
    import numpy as np

    tokenizer, encoder, decoder = model
    prompt = f"{text}\n{question} OPTIONS: - yes - no"
    tokens = tokenizer.encode(prompt).ids
    if len(tokens) > 512:
        raise Unavailable("The model context is too long. Try a shorter excerpt.")
    ids = np.array([tokens], dtype=np.int64)
    mask = np.ones_like(ids)
    hidden = encoder.run(None, {"input_ids": ids, "attention_mask": mask})[0]
    logits = decoder.run(
        ["logits"],
        {
            "input_ids": np.zeros((1, 1), np.int64),
            "encoder_attention_mask": mask,
            "encoder_hidden_states": hidden,
        },
    )[0][0, 0]
    # Constrain the first generated token to the two answer options.
    yes, no = (tokenizer.encode(word).ids[0] for word in ("yes", "no"))
    margin = float(logits[yes] - logits[no])
    if not np.isfinite(margin):
        raise Unavailable("The model returned an invalid answer.")
    return margin > 0.5


class Embedded:
    model = "FLAN-T5-small (ONNX)"

    def analyze(self, channel, text):
        if len(text.strip()) < 3:
            raise Unavailable("Enter a longer message for contextual analysis.")
        if not LOCK.acquire(timeout=15):
            raise Unavailable(
                "Another scan is loading the model. Please retry shortly."
            )
        try:
            model = load_model()
            findings = []
            for key, (regex, question) in QUESTIONS.items():
                match = re.search(regex, text, re.IGNORECASE)
                if not match:
                    continue
                context = text[max(0, match.start() - 48) : match.end() + 48]
                if re.search(
                    r"\b(?:never|do not|don't|no need to|not required)\b", context, re.IGNORECASE
                ):
                    continue
                if key == "malicious_link" and "[website " not in text:
                    continue
                if key == "payment" and channel == "Job offer":
                    key = "job_fee"
                if answer(model, context, question.format(cue=match[0])):
                    findings.append(Finding(pattern=key, quote=context))
            if not findings:
                # Check for an indirect financial demand even without a money keyword.
                snippet = text[:120]
                if (
                    len(snippet) >= 3
                    and answer(model, snippet, "Is the message asking for money?")
                    and re.search(
                        r"\b(?:send|lend|buy|cover|forward|contribute|remit)\b",
                        snippet,
                        re.IGNORECASE,
                    )
                    and not re.search(r"\b(?:never|do not|don't)\b", snippet, re.IGNORECASE)
                ):
                    findings.append(Finding(pattern="payment", quote=snippet))
            return Analysis(findings=findings)
        except Unavailable:
            raise
        except Exception:  # noqa: BLE001 - never log model data or inputs
            raise Unavailable(
                "Embedded model could not run. Check server memory and dependencies."
            ) from None
        finally:
            LOCK.release()
