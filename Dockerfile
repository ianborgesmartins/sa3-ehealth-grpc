# Multi-stage Dockerfile: compila contrato .proto + Java 21 com Maven e empacota JRE enxuta com OpenSSL
FROM maven:3.9.9-eclipse-temurin-21 AS builder
WORKDIR /build

COPY pom.xml .
RUN mvn -B dependency:go-offline

COPY src ./src
RUN mvn -B clean package

FROM eclipse-temurin:21-jre-alpine AS runtime
WORKDIR /app

RUN apk add --no-cache openssl netcat-openbsd

COPY --from=builder /build/target/sa3-ehealth-grpc-1.0.0.jar /app/sa3-ehealth-grpc.jar
COPY scripts/generate-certs.sh /app/generate-certs.sh
RUN sed -i 's/\r$//' /app/generate-certs.sh && chmod +x /app/generate-certs.sh \
    && mkdir -p /app/certs /app/data

EXPOSE 8443

ENTRYPOINT ["java", "-cp", "/app/sa3-ehealth-grpc.jar", "br.edu.ehealth.sa3.server.EHealthSa3Server"]
