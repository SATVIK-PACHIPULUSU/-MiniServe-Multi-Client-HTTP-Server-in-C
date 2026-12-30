FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Makefile ./
COPY include ./include
COPY src ./src

RUN make release

FROM ubuntu:24.04 AS runtime

WORKDIR /app
COPY --from=builder /src/bin/miniserve /app/bin/miniserve
COPY www /app/www

EXPOSE 8080/tcp
EXPOSE 8081/udp

ENTRYPOINT ["./bin/miniserve", "-p", "8080", "-u", "8081", "-r", "./www", "-m", "epoll"]
