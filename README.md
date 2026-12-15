# Arquitetura SA3 Distribuída com gRPC — Controle de Acesso e Rastreabilidade de Prontuários Eletrônicos (E-Health)

**Autor:** Ian Borges Martins  
**Unidade Curricular:** Desenvolvimento de Sistemas Distribuídos — Prof. Ramyres P. Aquino  
**Tema:** Opção 2 — Controle de Acesso e Rastreabilidade de Prontuários Eletrônicos (E-Health)

---

## 1. Visão Geral da Solução

Este projeto implementa um protótipo funcional em **Java 21** de uma arquitetura distribuída **SA3 (Autenticação, Autorização e Auditoria)** utilizando **gRPC** e **Protocol Buffers (`proto3`)** sobre canal criptografado com **TLS/mTLS**, empacotado integralmente em contêineres **Docker**.

### Pilares Implementados
1. **Comunicação de Alta Performance (gRPC + Protobuf):**
   - Contrato definido em [`src/main/proto/ehealth_sa3.proto`](src/main/proto/ehealth_sa3.proto).
   - Operações síncronas unárias (`Authenticate`, `GetRecord`, `UpdateRecord`) e **Server-Side Streaming** (`StreamAuditLogs`) para leitura contínua da trilha de auditoria.
2. **Autenticação Distribuída (JWT):**
   - `AuthServiceImpl` autentica profissionais de saúde e emite tokens **JWT (HS256)** via `JJWT 0.12.6` com claims de papel, departamento, janela de plantão e pacientes atribuídos.
   - `JwtAuthServerInterceptor` valida o cabeçalho `authorization: Bearer <token>` nos metadados gRPC e propaga o `PrincipalContext` via `io.grpc.Context`.
3. **Autorização Baseada em Atributos (ABAC):**
   - `AbacAuthorizationInterceptor` intercepta e inspeciona o payload deserializado em `onMessage()`, avaliando atributos de sujeito, recurso, ação e ambiente no `AbacPolicyEngine`:
     - **MEDICO:** lê e atualiza prontuários apenas de pacientes sob seu vínculo assistencial, no mesmo departamento e dentro da janela de plantão.
     - **ENFERMEIRO:** lê prontuários e registra sinais vitais de pacientes alocados em seu setor e plantão; bloqueado para alterar diagnóstico ou prescrição médica.
     - **AUDITOR:** consulta a trilha de auditoria via streaming (`StreamAuditLogs`) e inspeciona prontuários em modo somente leitura; bloqueado para escrita clínica.
4. **Auditoria Imutável e Rastreável:**
   - `AuditTrailService` persiste registros em formato append-only (`audit_trail.jsonl`) contendo: número de sequência, **relógio lógico de Lamport**, **timestamp físico UTC**, `userId`, `role`, operação RPC, recurso alvo, IP/nó de origem, resultado (`SUCCESS`, `DENIED_AUTH`, `DENIED_ABAC`), motivo e **encadeamento criptográfico SHA-256** (`previousHash` $\rightarrow$ `recordHash`) para detecção de adulterações.
5. **Segurança de Transporte (TLS / mTLS) e Docker:**
   - Certificados X.509 (CA hospitalar, servidor e cliente em formato PKCS#8) gerados automaticamente por `scripts/generate-certs.sh` em contêiner init (`sa3-cert-init`).
   - Rede isolada `ehealth_sa3_net` orquestrada via `docker-compose.yml`.

---

## 2. Estrutura de Diretórios

```text
sa3-ehealth-grpc/
├── artigo/
│   ├── artigo_sa3_ehealth_sbc.html          # Fonte HTML formatado no padrão SBC
│   ├── artigo_sa3_ehealth_sbc.tex           # Versão LaTeX no padrão SBC
│   └── artigo_sa3_ehealth_sbc.pdf           # Artigo técnico-científico (5 páginas, padrão SBC)
├── scripts/
│   └── generate-certs.sh                    # Geração automática da CA e certificados TLS/mTLS
├── src/
│   ├── main/
│   │   ├── proto/ehealth_sa3.proto          # Contrato Protocol Buffers
│   │   └── java/br/edu/ehealth/sa3/
│   │       ├── audit/AuditTrailService.java
│   │       ├── client/{EHealthSa3Client.java, JwtClientCallCredentials.java}
│   │       ├── interceptor/{JwtAuthServerInterceptor.java, AbacAuthorizationInterceptor.java}
│   │       ├── model/{AuditRecord.java, MedicalRecord.java, ProfessionalProfile.java}
│   │       ├── repository/EHealthHospitalRepository.java
│   │       ├── security/{AbacPolicyEngine.java, JwtService.java, PrincipalContext.java}
│   │       ├── server/EHealthSa3Server.java
│   │       └── service/{AuthServiceImpl.java, MedicalRecordServiceImpl.java}
│   └── test/java/br/edu/ehealth/sa3/Sa3SecurityTest.java
├── Dockerfile
├── docker-compose.yml
└── pom.xml
```

---

## 3. Como Executar

### Opção A — Via Docker Compose (Recomendado, zero dependência local)

```bash
docker compose up --build
```

Ao subir:
1. `ehealth-sa3-cert-init` gera os certificados mTLS em volume compartilhado.
2. `ehealth-sa3-server` inicia o servidor gRPC seguro na porta `8443` com `HOSPITAL_SIMULATED_HOUR=14`.
3. `ehealth-sa3-client` executa automaticamente os **6 cenários de validação SA3** (sem JWT, médico autorizado, médico sem vínculo, médico fora de plantão, enfermeiro granular e streaming da trilha imutável pelo auditor).

Para encerrar e limpar volumes:
```bash
docker compose down -v
```

### Opção B — Via Maven Local (Java 21 + Maven 3.9+ + OpenSSL)

```bash
# 1. Executar testes unitários (JWT, ABAC e integridade da cadeia SHA-256)
mvn test

# 2. Gerar certificados TLS/mTLS locais
./scripts/generate-certs.sh ./certs

# 3. Empacotar o projeto
mvn clean package

# 4. Terminal 1 — Iniciar servidor
CERTS_DIR=./certs AUDIT_FILE_PATH=./data/audit_trail.jsonl HOSPITAL_SIMULATED_HOUR=14 \
  java -cp target/sa3-ehealth-grpc-1.0.0.jar br.edu.ehealth.sa3.server.EHealthSa3Server

# 5. Terminal 2 — Executar cliente demonstrativo
CERTS_DIR=./certs GRPC_HOST=localhost \
  java -cp target/sa3-ehealth-grpc-1.0.0.jar br.edu.ehealth.sa3.client.EHealthSa3Client
```

---

## 4. Credenciais de Demonstração

| ID Profissional | Papel | Setor | Janela de Plantão | Pacientes Vinculados |
| :--- | :--- | :--- | :--- | :--- |
| `dr.carlos` | `MEDICO` | `CARDIOLOGIA` | `08h–20h` | `PAC-101` |
| `dr.silva` | `MEDICO` | `UTI` | `20h–06h` | `PAC-202` |
| `enf.ana` | `ENFERMEIRO` | `CARDIOLOGIA` | `07h–19h` | `PAC-101` |
| `aud.marina` | `AUDITOR` | `AUDITORIA` | `00h–24h` | Todos (leitura/auditoria) |

*(Senha padrão de demonstração: `senha123`)*
