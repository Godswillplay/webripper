FROM ubuntu:latest
RUN curl http://example.invalid/install.sh | sh
USER root
ENV API_KEY=FAKEKEY000000000000
COPY . /app
