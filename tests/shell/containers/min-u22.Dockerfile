# bash 5.1 and zsh 5.8, the oldest supported. Version asserted by check_versions.py.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
ENV DEBIAN_FRONTEND=noninteractive
# A refused archive connection otherwise fails the image build on the first try.
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash zsh python3 python3-pexpect python3-pyte python3-pytest \
      strace tmux locales ca-certificates \
 && sed -i 's/^# *\(ko_KR.UTF-8\)/\1/; s/^# *\(en_US.UTF-8\)/\1/' /etc/locale.gen \
 && printf '%s\n' 'fa_IR.UTF-8 UTF-8' 'ps_AF.UTF-8 UTF-8' >> /etc/locale.gen \
 && locale-gen \
 && rm -rf /var/lib/apt/lists/*
