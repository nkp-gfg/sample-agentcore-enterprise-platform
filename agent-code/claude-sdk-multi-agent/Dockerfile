# Adapted from fullstack-solution-template-for-agentcore
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

FROM public.ecr.aws/docker/library/python:3.13-slim

WORKDIR /app

# Container environment configuration.
# CLAUDE_CODE_USE_BEDROCK=1 is required for the Claude CLI to use Bedrock.
ENV DOCKER_CONTAINER=1 \
    OTEL_PYTHON_LOG_CORRELATION=true \
    PYTHONUNBUFFERED=1 \
    CLAUDE_CODE_USE_BEDROCK=1

# Install Node.js for claude-code CLI
RUN apt-get update && \
    apt-get install -y curl && \
    curl -fsSL https://deb.nodesource.com/setup_lts.x | bash - && \
    apt-get install -y nodejs && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 bedrock_agentcore

# Install claude-code only from the committed lockfile (every package pinned by
# integrity hash), as a non-root user, with dependency lifecycle scripts disabled.
# The install is then handed to root so the runtime user cannot modify it.
WORKDIR /opt/claude-code
COPY claude-sdk-multi-agent/claude-cli/package.json claude-sdk-multi-agent/claude-cli/package-lock.json ./
RUN chown bedrock_agentcore:bedrock_agentcore /opt/claude-code
USER bedrock_agentcore
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund --cache /tmp/claude-cli-npm-cache && \
    rm -rf /tmp/claude-cli-npm-cache
USER root
RUN chown -R root:root /opt/claude-code && \
    ln -s /opt/claude-code/node_modules/.bin/claude /usr/bin/claude
WORKDIR /app

# Copy and install agent-specific requirements
COPY claude-sdk-multi-agent/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir aws-opentelemetry-distro==0.16.0

# Copy shared utilities
COPY shared/ shared/

# Ensure claude config dir is writable by the non-root user
RUN mkdir -p /home/bedrock_agentcore/.claude && \
    chown -R bedrock_agentcore:bedrock_agentcore /home/bedrock_agentcore/.claude
USER bedrock_agentcore

ENV CLAUDE_CONFIG_DIR=/home/bedrock_agentcore/.claude

EXPOSE 8080

# Copy agent code files
COPY claude-sdk-multi-agent/agent.py .
COPY claude-sdk-multi-agent/code_int_mcp/ code_int_mcp/
COPY claude-sdk-multi-agent/agents/ agents/

# Healthcheck using Python
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/ping', timeout=2)" || exit 1

# Start agent with OpenTelemetry instrumentation
CMD ["opentelemetry-instrument", "python", "-m", "agent"]
