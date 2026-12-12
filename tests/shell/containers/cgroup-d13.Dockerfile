# Command cgroup cells (M6 C3): python test tools, a FUSE mount for the
# survivor fixture, strace for the helper's command stage counts and git for
# the repository the collect and builtin stages make. Run once as a default container (negative cell) and once
# privileged (the atomic path).
FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ENV DEBIAN_FRONTEND=noninteractive
# A refused archive connection otherwise fails the image build on the first try.
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pexpect python3-pytest bindfs fuse3 strace git \
 && rm -rf /var/lib/apt/lists/*
