# Current distribution shells (bash, zsh, fish). Versions are recorded, not asserted.
FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
ENV DEBIAN_FRONTEND=noninteractive
# A refused archive connection otherwise fails the image build on the first try.
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash zsh fish python3 python3-pexpect python3-pyte python3-pytest \
      strace tmux locales ca-certificates \
 && sed -i 's/^# *\(ko_KR.UTF-8\)/\1/; s/^# *\(en_US.UTF-8\)/\1/' /etc/locale.gen \
 && printf '%s\n' 'fa_IR.UTF-8 UTF-8' 'ps_AF.UTF-8 UTF-8' >> /etc/locale.gen \
 && locale-gen \
 && rm -rf /var/lib/apt/lists/*
