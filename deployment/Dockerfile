FROM python:3.12-slim
WORKDIR /app
COPY requirements-core.txt .
RUN pip install --no-cache-dir -r requirements-core.txt
# Build with the repository root as context: no duplicated Python sources.
COPY ckks_homomorphic_encryption/ ckks_homomorphic_encryption/
COPY logistic_regression_model/ logistic_regression_model/
COPY server_module/ server_module/
EXPOSE 5001
CMD ["python", "-m", "server_module.server_app", "--host", "0.0.0.0", "--port", "5001", "--model-path", "/models/lr_model.joblib"]
