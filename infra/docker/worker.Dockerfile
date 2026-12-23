# syntax=docker/dockerfile:1.7
# The worker needs git (isolated worktrees for remediation) and terraform for the
# restricted runner (fmt, validate, fresh plans; providers only from a mounted
# mirror, never downloaded). Runs as a non-root user without a Docker socket.
ARG GO_IMAGE=golang:1.26.12-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-20261123-slim
ARG TERRAFORM_VERSION=1.17.3
# sha256 of terraform_1.17.3_linux_amd64.zip from HashiCorp's SHA256SUMS
ARG TERRAFORM_SHA256=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510

FROM ${RUNTIME_IMAGE} AS terraform
ARG TERRAFORM_VERSION
ARG TERRAFORM_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/* \
    && curl -fsSLo /tmp/terraform.zip "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
    && echo "${TERRAFORM_SHA256}  /tmp/terraform.zip" | sha256sum -c - \
    && unzip -d /usr/local/bin /tmp/terraform.zip terraform && rm /tmp/terraform.zip

FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/root/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/worker ./cmd/worker

FROM ${RUNTIME_IMAGE}
# upgrade: security updates released after the pinned base image
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin cspm \
    && install -d -o 10001 -g 10001 /tf-cache
COPY --from=build /out/worker /usr/local/bin/worker
COPY --from=terraform /usr/local/bin/terraform /usr/local/bin/terraform
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/worker"]
