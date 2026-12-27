FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY src /app/src
COPY cases/public /app/cases/public
COPY examples /app/examples
COPY docs /app/docs
COPY scripts /app/scripts

RUN pip install --no-cache-dir .

ENV DRAWERRR_NO_NETWORK=1

CMD ["python", "scripts/run_cases_tree.py", "--outcome", "data_leakage", \
     "--adapter", "/app/examples/regex_redactor/adapter.py", \
     "--cases-root", "/app/cases/public/data_leakage/text", \
     "--out", "/app/results/scorecard.json"]