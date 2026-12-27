FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY src /app/src
COPY cases/public /app/cases/public
COPY examples /app/examples
COPY docs /app/docs

RUN pip install --no-cache-dir .

ENV DRAWERRR_NO_NETWORK=1

CMD ["python", "-m", "drawerrr_eval", "run", "--outcome", "data_leakage", \
     "--adapter", "/app/examples/regex_redactor/adapter.py", \
     "--cases", "/app/cases/public/data_leakage", \
     "--out", "/app/results/scorecard.json"]