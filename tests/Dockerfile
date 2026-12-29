# Verifier image: scores an answer file against this task's ground truth.
# Deliberately minimal and independent of the agent's analysis environment.
FROM python:3.12-slim

WORKDIR /verifier
COPY score.py matching.py ground_truth.json accepted_values.json test.sh /verifier/
RUN chmod +x /verifier/test.sh

ENTRYPOINT ["/verifier/test.sh"]
