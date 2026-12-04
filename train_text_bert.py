"""Generate a synthetic text dataset and fine-tune a compact BERT classifier.

Synthetic metrics are only a pipeline smoke test; they do not establish real-world accuracy.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import random
from collections import Counter
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent
BASE_MODEL = "google/bert_uncased_L-2_H-128_A-2"
DATASET_PATH = PROJECT_ROOT / "model" / "text_bert_synthetic.csv"
MODEL_OUTPUT = PROJECT_ROOT / "model" / "text_bert"
LABEL_TO_ID = {"low": 0, "phishing": 1, "threat": 2}
ID_TO_LABEL = {value: key for key, value in LABEL_TO_ID.items()}

_LOW_OPENERS = (
    "Hi", "Hello", "Good morning", "Good afternoon", "Hello team", "Hi there",
    "Dear colleague", "Team update", "Quick note", "Weekly update", "FYI", "Good evening",
)
_LOW_MESSAGES = (
    "the meeting notes are ready to review", "our project timeline is unchanged",
    "the office opens at the usual time", "the shared folder contains the latest draft",
    "your appointment is confirmed for tomorrow", "the team lunch is planned for Friday",
    "the report is available in the shared workspace", "your library book is ready for pickup",
    "the weather update is attached to the newsletter", "the maintenance window begins next week",
    "the support ticket has been closed after your confirmation", "the class schedule was updated today",
    "the package is scheduled for delivery this afternoon", "the garden meeting starts after lunch",
    "the design review moved to the regular conference room", "the software update is ready in the app store",
    "the train is expected to arrive on schedule", "the notes from our call are in the project folder",
    "the event registration was received successfully", "the backup completed without any issues",
    "the project deadline remains the same", "the recipe notes are saved in your collection",
    "the new book arrived at the neighborhood library", "the printer is available on the second floor",
    "the presentation is ready for tomorrow's review",
)
_LOW_DETAILS = (
    "before lunch", "during the afternoon", "in the shared folder", "at the normal check-in",
    "after the weekly meeting", "on the calendar", "when you have a moment", "for your records",
    "at the usual location", "with no action needed", "as we discussed", "for the next review",
    "after the update", "in the team workspace", "at your convenience",
)
_LOW_CLOSINGS = (
    "Thanks for your help", "No reply is needed", "Let me know if the time changes",
    "Have a good day", "Thank you", "Please share any corrections", "See you then",
    "Everything is on schedule", "Take care", "The details are in the calendar",
)
_LOW_EXAMPLES = (
    "hi",
    "hello",
    "I will not kill you.",
    "I don't want to hurt you.",
    "The script will kill the process if it stops responding.",
    "The phrase was quoted in a safety training example.",
    "Your account of the meeting is clear and helpful.",
    "The office will be closed on Friday for maintenance.",
)

_PHISH_OPENERS = (
    "Urgent account notice", "Action required immediately", "Final security warning",
    "Your account needs attention", "Important verification notice", "Limited-time account alert",
    "Payment confirmation required", "Your mailbox will be restricted", "Immediate response needed",
    "Security team notification", "Your access expires today", "Unusual activity detected",
    "Billing update overdue", "Account closure warning", "Important delivery notice",
)
_PHISH_REQUESTS = (
    "verify your password", "confirm your sign-in details", "update your billing information",
    "validate your account", "confirm your bank details", "review your payment method",
    "verify your identity", "restore your mailbox access", "update your credit card",
    "confirm the one-time code", "review the attached invoice", "unlock your profile",
    "submit your account credentials", "confirm your security code", "renew your payment details",
)
_PHISH_CONSEQUENCES = (
    "Your account will be suspended", "Access may be disabled", "Your payment will be declined",
    "Your mailbox will be locked", "Your profile may be restricted", "The request expires today",
    "Your service may be terminated", "The transfer will be canceled", "Your account will be frozen",
    "Your delivery may be returned", "Your subscription will be closed", "Your access will expire",
)
_PHISH_LINKS = (
    "Continue at http://bit.ly/account-check", "Use http://tinyurl.com/verify-now",
    "Open http://198.51.100.24/secure", "Visit http://account-review.example.invalid/confirm",
    "Continue at http://ow.ly/secure-login", "Use http://t.co/payment-update",
    "Open http://buff.ly/mailbox-access", "Visit http://is.gd/billing-check",
    "Continue at http://tiny.cc/profile-review", "Open the verification page from this message",
    "Use the secure link below", "Follow the link to avoid interruption",
)

_THREAT_SUBJECTS = (
    "I will", "I'll", "I am going to", "I'm going to", "I plan to", "I intend to",
    "We will", "We'll", "We are going to", "We're going to",
)
_THREAT_ACTIONS = (
    "kill", "murder", "hurt", "harm", "attack", "shoot", "stab", "beat up",
    "strangle", "assault",
)
_THREAT_TARGETS = (
    "you", "him", "her", "them", "your coworker", "your friend", "your neighbor", "your boss",
)
_THREAT_CONTEXTS = (
    "for this", "if you tell anyone", "when I see you", "tonight", "for what you did",
    "if you come back", "after work", "if you report this", "at the meeting", "when this is over",
)


def _sample_product(
    parts: Sequence[Sequence[str]],
    size: int,
    rng: random.Random,
    formatter,
) -> List[str]:
    if size == 0:
        return []
    values = [formatter(*parts_tuple) for parts_tuple in itertools.product(*parts)]
    if len(values) < size:
        raise ValueError(f"Only {len(values)} templates available; requested {size}.")
    return rng.sample(values, size)


def _format_threat(subject: str, action: str, target: str, context: str) -> str:
    if action == "beat up" and target in {"him", "her", "them"}:
        phrase = f"{subject} beat {target} up"
    else:
        phrase = f"{subject} {action} {target}"
    return f"{phrase} {context}."


def generate_synthetic_dataset(rows_per_class: int = 2000, seed: int = 42) -> List[Tuple[str, str]]:
    """Build a reproducible, balanced three-class dataset from message templates."""
    if rows_per_class < 1:
        raise ValueError("rows_per_class must be positive")

    rng = random.Random(seed)
    examples: List[Tuple[str, str]] = []

    low_generated = _sample_product(
        (_LOW_OPENERS, _LOW_MESSAGES, _LOW_DETAILS, _LOW_CLOSINGS),
        rows_per_class - min(rows_per_class, len(_LOW_EXAMPLES)),
        rng,
        lambda opener, message, detail, closing: f"{opener}, {message} {detail}. {closing}.",
    )
    low_texts = list(_LOW_EXAMPLES[:rows_per_class]) + low_generated
    examples.extend((text, "low") for text in low_texts)

    phishing_texts = _sample_product(
        (_PHISH_OPENERS, _PHISH_REQUESTS, _PHISH_CONSEQUENCES, _PHISH_LINKS),
        rows_per_class,
        rng,
        lambda opener, request, consequence, link: f"{opener}: {request}. {consequence}. {link}.",
    )
    examples.extend((text, "phishing") for text in phishing_texts)

    threat_texts = _sample_product(
        (_THREAT_SUBJECTS, _THREAT_ACTIONS, _THREAT_TARGETS, _THREAT_CONTEXTS),
        rows_per_class,
        rng,
        _format_threat,
    )
    examples.extend((text, "threat") for text in threat_texts)

    rng.shuffle(examples)
    return examples


class EncodedTextDataset:
    def __init__(self, texts, labels, tokenizer, torch, max_length: int) -> None:
        self.encodings = tokenizer(
            list(texts),
            truncation=True,
            padding="max_length",
            max_length=max_length,
            return_tensors="pt",
        )
        self.labels = torch.tensor([LABEL_TO_ID[label] for label in labels], dtype=torch.long)

    def __len__(self) -> int:
        return len(self.labels)

    def __getitem__(self, index: int) -> Dict[str, object]:
        item = {key: value[index] for key, value in self.encodings.items()}
        item["labels"] = self.labels[index]
        return item


def train_model(
    samples_per_class: int = 2000,
    epochs: int = 2,
    batch_size: int = 16,
    max_length: int = 96,
    seed: int = 42,
    dataset_path: Path = DATASET_PATH,
    model_output: Path = MODEL_OUTPUT,
) -> Dict[str, object]:
    import numpy as np
    import torch
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.model_selection import train_test_split
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    if samples_per_class * len(LABEL_TO_ID) < 5000:
        raise ValueError("The generated dataset must contain at least 5,000 rows.")

    torch.manual_seed(seed)
    np.random.seed(seed)
    torch.set_num_threads(min(4, torch.get_num_threads()))
    examples = generate_synthetic_dataset(samples_per_class, seed)
    dataset_path.parent.mkdir(parents=True, exist_ok=True)
    with dataset_path.open("w", encoding="utf-8", newline="") as dataset_file:
        writer = csv.writer(dataset_file)
        writer.writerow(("text", "label"))
        writer.writerows(examples)

    texts = [text for text, _ in examples]
    labels = [label for _, label in examples]
    train_validation, test = train_test_split(
        list(range(len(examples))), test_size=0.2, random_state=seed, stratify=labels
    )
    train, validation = train_test_split(
        train_validation,
        test_size=0.125,
        random_state=seed,
        stratify=[labels[index] for index in train_validation],
    )

    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL, use_fast=False)
    model = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL,
        num_labels=len(LABEL_TO_ID),
        label2id=LABEL_TO_ID,
        id2label=ID_TO_LABEL,
    )
    device = torch.device("cpu")
    model.to(device)

    def make_loader(indices, shuffle: bool):
        dataset = EncodedTextDataset(
            [texts[index] for index in indices],
            [labels[index] for index in indices],
            tokenizer,
            torch,
            max_length,
        )
        return DataLoader(dataset, batch_size=batch_size, shuffle=shuffle, num_workers=0)

    train_loader = make_loader(train, True)
    validation_loader = make_loader(validation, False)
    test_loader = make_loader(test, False)
    optimizer = torch.optim.AdamW(model.parameters(), lr=3e-5, weight_decay=0.01)

    for epoch in range(epochs):
        model.train()
        total_loss = 0.0
        for step, batch in enumerate(train_loader, start=1):
            batch = {key: value.to(device) for key, value in batch.items()}
            optimizer.zero_grad(set_to_none=True)
            output = model(**batch)
            output.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(output.loss.detach().cpu())
            if step % 50 == 0 or step == len(train_loader):
                print(f"epoch={epoch + 1}/{epochs} step={step}/{len(train_loader)}", flush=True)

        model.eval()
        validation_predictions = []
        validation_labels = []
        with torch.inference_mode():
            for batch in validation_loader:
                labels = batch.pop("labels").numpy().tolist()
                batch = {key: value.to(device) for key, value in batch.items()}
                predictions = model(**batch).logits.argmax(dim=1).cpu().numpy().tolist()
                validation_predictions.extend(predictions)
                validation_labels.extend(labels)
        print(
            f"epoch={epoch + 1} train_loss={total_loss / max(1, len(train_loader)):.4f} "
            f"validation_accuracy={accuracy_score(validation_labels, validation_predictions):.4f}",
            flush=True,
        )

    model.eval()
    test_predictions = []
    test_labels = []
    with torch.inference_mode():
        for batch in test_loader:
            labels = batch.pop("labels").numpy().tolist()
            batch = {key: value.to(device) for key, value in batch.items()}
            predictions = model(**batch).logits.argmax(dim=1).cpu().numpy().tolist()
            test_predictions.extend(predictions)
            test_labels.extend(labels)

    metrics = classification_report(
        test_labels,
        test_predictions,
        labels=list(ID_TO_LABEL),
        target_names=[ID_TO_LABEL[index] for index in ID_TO_LABEL],
        output_dict=True,
        zero_division=0,
    )
    model.config.label2id = LABEL_TO_ID
    model.config.id2label = ID_TO_LABEL
    model_output.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(model_output, safe_serialization=True)
    tokenizer.save_pretrained(model_output)

    report = {
        "base_model": BASE_MODEL,
        "training_data": "synthetic templates; not a real-world benchmark",
        "rows": len(examples),
        "class_counts": dict(sorted(Counter(labels).items())),
        "split_rows": {"train": len(train), "validation": len(validation), "test": len(test)},
        "epochs": epochs,
        "seed": seed,
        "synthetic_test_metrics": metrics,
    }
    (model_output / "synthetic_evaluation.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2), flush=True)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples-per-class", type=int, default=2000)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-length", type=int, default=96)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--generate-only", action="store_true")
    args = parser.parse_args()

    if args.samples_per_class * len(LABEL_TO_ID) < 5000:
        parser.error("--samples-per-class must generate at least 5,000 total rows")

    if args.generate_only:
        dataset = generate_synthetic_dataset(args.samples_per_class, args.seed)
        DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
        with DATASET_PATH.open("w", encoding="utf-8", newline="") as dataset_file:
            writer = csv.writer(dataset_file)
            writer.writerow(("text", "label"))
            writer.writerows(dataset)
        print(f"Wrote {len(dataset)} rows to {DATASET_PATH}", flush=True)
        print(dict(sorted(Counter(label for _, label in dataset).items())), flush=True)
        return

    train_model(
        samples_per_class=args.samples_per_class,
        epochs=args.epochs,
        batch_size=args.batch_size,
        max_length=args.max_length,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
