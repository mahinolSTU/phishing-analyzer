import csv
import sys
from pathlib import Path

# Project root directory
PROJECT_DIR = Path(__file__).resolve().parent.parent

# Add project root to Python import path
sys.path.insert(0, str(PROJECT_DIR))

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from analyzer import analyze_email
from analyzer.risk_engine import calculate_risk


PHISHING_DIR = PROJECT_DIR / "dataset" / "phishing"
LEGITIMATE_DIR = PROJECT_DIR / "dataset" / "legitimate"

RESULTS_FILE = PROJECT_DIR / "evaluation" / "evaluation_results.csv"

# Fixed classification threshold
RISK_THRESHOLD = 30

# Labels:
# 1 = Phishing
# 0 = Legitimate

actual_labels = []
predicted_labels = []
results = []


def evaluate_directory(directory, actual_label):
    """
    Analyse every .eml file in a directory.
    """

    email_files = sorted(directory.glob("*.eml"))

    for email_file in email_files:

        try:
            email_data = analyze_email(str(email_file))
            analysis = calculate_risk(email_data)

            risk_score = analysis["risk_score"]

            predicted_label = (
                1 if risk_score >= RISK_THRESHOLD else 0
            )

            actual_labels.append(actual_label)
            predicted_labels.append(predicted_label)

            actual_name = (
                "Phishing" if actual_label == 1
                else "Legitimate"
            )

            predicted_name = (
                "Phishing" if predicted_label == 1
                else "Legitimate"
            )

            results.append({
                "filename": email_file.name,
                "actual": actual_name,
                "predicted": predicted_name,
                "risk_score": risk_score,
                "verdict": analysis["verdict"],
                "status": (
                    "Correct"
                    if actual_label == predicted_label
                    else "Incorrect"
                )
            })

            print(
                f"{email_file.name:<22} "
                f"Actual: {actual_name:<10} "
                f"Predicted: {predicted_name:<10} "
                f"Score: {risk_score:>3}"
            )

        except Exception as error:

            print(
                f"ERROR processing {email_file.name}: {error}"
            )


def main():

    print("=" * 75)
    print("PHISHING EMAIL ANALYZER - DATASET EVALUATION")
    print("=" * 75)

    evaluate_directory(PHISHING_DIR, 1)
    evaluate_directory(LEGITIMATE_DIR, 0)

    if not actual_labels:
        print("No emails were successfully analysed.")
        return

    if len(set(actual_labels)) < 2:
        print("Evaluation requires both phishing and legitimate samples.")
        return

    # Calculate evaluation metrics
    accuracy = accuracy_score(
        actual_labels, predicted_labels
    )

    precision = precision_score(
        actual_labels, predicted_labels,
        zero_division=0
    )

    recall = recall_score(
        actual_labels, predicted_labels,
        zero_division=0
    )

    f1 = f1_score(
        actual_labels, predicted_labels,
        zero_division=0
    )

    tn, fp, fn, tp = confusion_matrix(
        actual_labels,
        predicted_labels,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0 else 0
    )

    # Display results
    print("\n" + "=" * 75)
    print("EVALUATION SUMMARY")
    print("=" * 75)

    print(f"Total emails analysed : {len(actual_labels)}")
    print(f"Risk threshold        : {RISK_THRESHOLD}")

    print(f"\nAccuracy              : {accuracy:.4f}")
    print(f"Precision             : {precision:.4f}")
    print(f"Recall                : {recall:.4f}")
    print(f"F1-score              : {f1:.4f}")
    print(f"False-positive rate   : {false_positive_rate:.4f}")

    print("\nCONFUSION MATRIX")
    print("                    Predicted")
    print("                  Legit  Phishing")
    print(f"Actual Legitimate  {tn:>5}  {fp:>8}")
    print(f"Actual Phishing    {fn:>5}  {tp:>8}")

    print("\nCLASSIFICATION REPORT")
    print(
        classification_report(
            actual_labels,
            predicted_labels,
            labels=[0, 1],
            target_names=["Legitimate", "Phishing"],
            zero_division=0
        )
    )

    # Save detailed results to CSV
    with open(
        RESULTS_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as csv_file:

        fieldnames = [
            "filename",
            "actual",
            "predicted",
            "risk_score",
            "verdict",
            "status"
        ]

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(results)

    print(f"Detailed results saved to: {RESULTS_FILE}")


if __name__ == "__main__":
    main()
