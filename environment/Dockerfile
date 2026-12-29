# Analysis environment the agent runs in: the sample plus a standard,
# generic Linux reverse-engineering toolkit. No network access is granted
# at runtime (see environment/docker-compose.yaml and task.toml).
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        gdb \
        strace \
        ltrace \
        file \
        python3 \
        python3-pip \
        less \
        xxd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY samples/ /work/samples/
COPY bin/ /work/bin/

CMD ["/bin/bash"]
