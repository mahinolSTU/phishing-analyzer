
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from flask import Flask, request, render_template_string

from analyzer import analyze_email
from analyzer.risk_engine import calculate_risk


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


CATEGORY_DESCRIPTIONS = {
    "headers": "Checks sender information, Reply-To and email authentication.",
    "urls": "Checks links for suspicious destinations and URL characteristics.",
    "domains": "Checks domains for suspicious naming patterns.",
    "attachments": "Checks attachment extensions, signatures and MIME types.",
    "content": "Checks the email subject and body for suspicious language.",
    "brand": "Checks whether the sender display name may be impersonating a known brand."
}


PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <title>Phishing Email Analyzer</title>

    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f3f5f9;
            color: #202938;
            max-width: 900px;
            margin: 35px auto;
            padding: 0 18px;
        }

        h1, h2, h3 {
            color: #202938;
        }

        .card {
            background: white;
            border-radius: 12px;
            padding: 22px;
            margin: 18px 0;
            overflow-wrap: anywhere;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.04);
        }

        button {
            background: #2454d6;
            color: white;
            border: 0;
            padding: 11px 20px;
            border-radius: 7px;
            cursor: pointer;
            font-size: 15px;
        }

        button:hover {
            background: #183fa8;
        }

        input {
            margin: 12px 0;
            max-width: 100%;
        }

        .bar {
            height: 15px;
            background: #e4e7ee;
            border-radius: 10px;
            overflow: hidden;
            margin: 15px 0;
        }

        .bar div {
            height: 100%;
        }

        .finding {
            border-left: 5px solid #c62828;
            padding: 12px;
            margin: 10px 0;
            background: #f8f9fc;
        }

        .category {
            border-bottom: 1px solid #e4e7ee;
            padding: 12px 0;
        }

        .category:last-child {
            border-bottom: none;
        }

        .muted {
            color: #687386;
            font-size: 14px;
        }

        .score {
            font-size: 38px;
            font-weight: bold;
        }

        .error {
            border-left: 5px solid #c62828;
        }
    </style>
</head>

<body>

<h1>Phishing Email Analyzer</h1>

<p class="muted">
    Analyze email headers, URLs, domains, attachments
    and email content to identify suspicious indicators.
</p>

<div class="card">
    <form method="POST" enctype="multipart/form-data">

        <label for="email">
            <strong>Select an email file (.eml):</strong>
        </label>

        <br>

        <input
            type="file"
            id="email"
            name="email"
            accept=".eml"
            required
        >

        <br>

        <button type="submit">Analyze Email</button>

    </form>

    <p class="muted">
        Maximum file size: 2 MB.
        Do not upload private or confidential emails.
    </p>
</div>

{% if error %}
<div class="card error">
    <strong>Error:</strong> {{ error }}
</div>
{% endif %}


{% if result %}

<div class="card">

    <h2 style="color: {{ color }}">
        {{ result.verdict }}
    </h2>

    <div class="score">
        {{ result.risk_score }}/100
    </div>

    <div class="bar">
        <div
            style="width: {{ result.risk_score }}%;
                   background: {{ color }};">
        </div>
    </div>

    <p>
        <strong>From:</strong>
        {{ email.sender.address }}
    </p>

    <p>
        <strong>Subject:</strong>
        {{ email.subject }}
    </p>

</div>


<div class="card">

    <h2>Analysis Breakdown</h2>

    {% for category, analysis in result.analysis.items() %}

        <div class="category">

            <h3>
                {{ category|replace("_", " ")|title }}
            </h3>

            <p class="muted">
                {{ descriptions.get(category, "") }}
            </p>

            <p>
                <strong>Score:</strong>
                {{ analysis.score }}/100
            </p>

            {% if analysis.findings %}

                {% for finding in analysis.findings %}

                    <div class="finding">
                        {{ finding }}
                    </div>

                {% endfor %}

            {% else %}

                <p class="muted">
                    No suspicious indicators detected.
                </p>

            {% endif %}

        </div>

    {% endfor %}

</div>


<div class="card">

    <h2>Overall Findings</h2>

    {% for finding in result.findings %}

        <div class="finding">

            <strong>
                {{ finding.category|capitalize }}
            </strong>

            <br>

            {{ finding.description }}

        </div>

    {% else %}

        <p class="muted">
            No suspicious indicators detected.
        </p>

    {% endfor %}

</div>

{% endif %}

</body>
</html>
"""


@app.errorhandler(413)
def file_too_large(error):
    return render_template_string(
        PAGE,
        error="File is too large. Maximum size is 2 MB.",
        result=None,
        email=None,
        color=None,
        descriptions=CATEGORY_DESCRIPTIONS
    ), 413


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    email = None
    error = None
    color = None

    if request.method == "POST":

        uploaded_file = request.files.get("email")

        if not uploaded_file or not uploaded_file.filename:

            error = "Please select an email file."

        elif Path(uploaded_file.filename).suffix.lower() != ".eml":

            error = "Only .eml files are supported."

        else:

            temp_path = None

            try:

                with NamedTemporaryFile(
                    suffix=".eml",
                    delete=False
                ) as tmp:

                    temp_path = tmp.name
                    uploaded_file.save(tmp)

                if os.path.getsize(temp_path) == 0:
                    raise ValueError(
                        "The uploaded email file is empty."
                    )

                email = analyze_email(temp_path)
                result = calculate_risk(email)

                if result["risk_score"] >= 60:
                    color = "#c62828"

                elif result["risk_score"] >= 30:
                    color = "#c77700"

                else:
                    color = "#2e7d32"

            except (ValueError, OSError) as exc:

                error = str(exc)

            except Exception:

                app.logger.exception(
                    "Email analysis failed"
                )

                error = (
                    "An unexpected error occurred during analysis."
                )

            finally:

                if temp_path and os.path.exists(temp_path):
                    os.remove(temp_path)

    return render_template_string(
        PAGE,
        result=result,
        email=email,
        error=error,
        color=color,
        descriptions=CATEGORY_DESCRIPTIONS
    )


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
