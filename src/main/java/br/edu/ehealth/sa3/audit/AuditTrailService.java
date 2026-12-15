package br.edu.ehealth.sa3.audit;

import br.edu.ehealth.sa3.model.AuditRecord;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Logger;

/**
 * Serviço de trilha de auditoria imutável e rastreável (append-only).
 * Cada entrada contém relógio lógico de Lamport, timestamp físico UTC, origem (IP/nó),
 * identificador do usuário, operação invocada e encadeamento criptográfico SHA-256
 * (estilo blockchain/hash-chain) para detecção de adulterações.
 */
public class AuditTrailService {
    private static final Logger logger = Logger.getLogger(AuditTrailService.class.getName());
    private static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    private final Path auditFilePath;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final List<AuditRecord> inMemoryRecords = new ArrayList<>();
    private final AtomicLong sequenceCounter = new AtomicLong(0);
    private final AtomicLong lamportClock = new AtomicLong(0);
    private String lastHash = GENESIS_HASH;

    public AuditTrailService(Path auditFilePath) {
        this.auditFilePath = auditFilePath;
        initializeFromDisk();
    }

    private synchronized void initializeFromDisk() {
        try {
            if (auditFilePath.getParent() != null) {
                Files.createDirectories(auditFilePath.getParent());
            }
            if (Files.exists(auditFilePath)) {
                List<String> lines = Files.readAllLines(auditFilePath, StandardCharsets.UTF_8);
                for (String line : lines) {
                    if (!line.isBlank()) {
                        AuditRecord rec = objectMapper.readValue(line, AuditRecord.class);
                        inMemoryRecords.add(rec);
                        sequenceCounter.set(rec.getSequenceNumber());
                        lamportClock.set(Math.max(lamportClock.get(), rec.getLogicalTimestamp()));
                        lastHash = rec.getRecordHash();
                    }
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("Falha ao inicializar trilha de auditoria: " + e.getMessage(), e);
        }
    }

    public synchronized AuditRecord recordEvent(
            String userId,
            String role,
            String operation,
            String resourceId,
            String originIp,
            String originNode,
            String outcome,
            String reason) {

        long seq = sequenceCounter.incrementAndGet();
        long logicalTime = lamportClock.incrementAndGet();
        String physicalTime = Instant.now().toString();
        String prevHash = lastHash;

        String safeUser = userId != null ? userId : "ANONYMOUS";
        String safeRole = role != null ? role : "NONE";
        String safeResource = resourceId != null ? resourceId : "-";
        String safeIp = originIp != null ? originIp : "unknown";
        String safeNode = originNode != null ? originNode : "unknown-node";

        String payload = String.join("|",
                String.valueOf(seq),
                String.valueOf(logicalTime),
                physicalTime,
                safeUser,
                safeRole,
                operation,
                safeResource,
                safeIp,
                safeNode,
                outcome,
                reason,
                prevHash
        );
        String recordHash = sha256Hex(payload);

        AuditRecord record = new AuditRecord(
                seq, logicalTime, physicalTime,
                safeUser, safeRole, operation, safeResource,
                safeIp, safeNode, outcome, reason,
                prevHash, recordHash
        );

        appendToFile(record);
        inMemoryRecords.add(record);
        lastHash = recordHash;

        logger.info(String.format("[AUDIT #%d | L=%d] user=%s role=%s op=%s res=%s ip=%s outcome=%s",
                seq, logicalTime, safeUser, safeRole, operation, safeResource, safeIp, outcome));
        return record;
    }

    public synchronized List<AuditRecord> getAllRecords() {
        return List.copyOf(inMemoryRecords);
    }

    /**
     * Verifica toda a cadeia de hashes SHA-256 para garantir inviolabilidade dos registros.
     */
    public synchronized boolean verifyHashChainIntegrity() {
        String expectedPrev = GENESIS_HASH;
        for (AuditRecord rec : inMemoryRecords) {
            if (!expectedPrev.equals(rec.getPreviousHash())) {
                return false;
            }
            String payload = String.join("|",
                    String.valueOf(rec.getSequenceNumber()),
                    String.valueOf(rec.getLogicalTimestamp()),
                    rec.getPhysicalTimestamp(),
                    rec.getUserId(),
                    rec.getRole(),
                    rec.getOperation(),
                    rec.getResourceId(),
                    rec.getOriginIp(),
                    rec.getOriginNode(),
                    rec.getOutcome(),
                    rec.getReason(),
                    rec.getPreviousHash()
            );
            String recomputed = sha256Hex(payload);
            if (!recomputed.equals(rec.getRecordHash())) {
                return false;
            }
            expectedPrev = rec.getRecordHash();
        }
        return true;
    }

    private void appendToFile(AuditRecord record) {
        try {
            String jsonLine = objectMapper.writeValueAsString(record) + System.lineSeparator();
            Files.writeString(
                    auditFilePath,
                    jsonLine,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
        } catch (IOException e) {
            throw new IllegalStateException("Erro ao persistir registro de auditoria: " + e.getMessage(), e);
        }
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Algoritmo SHA-256 indisponível.", e);
        }
    }
}
