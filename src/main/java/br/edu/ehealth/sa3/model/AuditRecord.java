package br.edu.ehealth.sa3.model;

/**
 * Registro de auditoria imutável encadeado criptograficamente (SHA-256),
 * combinando relógio lógico de Lamport e timestamp físico UTC.
 */
public class AuditRecord {
    private long sequenceNumber;
    private long logicalTimestamp;
    private String physicalTimestamp;
    private String userId;
    private String role;
    private String operation;
    private String resourceId;
    private String originIp;
    private String originNode;
    private String outcome;
    private String reason;
    private String previousHash;
    private String recordHash;

    public AuditRecord() {
    }

    public AuditRecord(
            long sequenceNumber,
            long logicalTimestamp,
            String physicalTimestamp,
            String userId,
            String role,
            String operation,
            String resourceId,
            String originIp,
            String originNode,
            String outcome,
            String reason,
            String previousHash,
            String recordHash) {
        this.sequenceNumber = sequenceNumber;
        this.logicalTimestamp = logicalTimestamp;
        this.physicalTimestamp = physicalTimestamp;
        this.userId = userId;
        this.role = role;
        this.operation = operation;
        this.resourceId = resourceId;
        this.originIp = originIp;
        this.originNode = originNode;
        this.outcome = outcome;
        this.reason = reason;
        this.previousHash = previousHash;
        this.recordHash = recordHash;
    }

    public long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(long sequenceNumber) { this.sequenceNumber = sequenceNumber; }

    public long getLogicalTimestamp() { return logicalTimestamp; }
    public void setLogicalTimestamp(long logicalTimestamp) { this.logicalTimestamp = logicalTimestamp; }

    public String getPhysicalTimestamp() { return physicalTimestamp; }
    public void setPhysicalTimestamp(String physicalTimestamp) { this.physicalTimestamp = physicalTimestamp; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    public String getOperation() { return operation; }
    public void setOperation(String operation) { this.operation = operation; }

    public String getResourceId() { return resourceId; }
    public void setResourceId(String resourceId) { this.resourceId = resourceId; }

    public String getOriginIp() { return originIp; }
    public void setOriginIp(String originIp) { this.originIp = originIp; }

    public String getOriginNode() { return originNode; }
    public void setOriginNode(String originNode) { this.originNode = originNode; }

    public String getOutcome() { return outcome; }
    public void setOutcome(String outcome) { this.outcome = outcome; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getPreviousHash() { return previousHash; }
    public void setPreviousHash(String previousHash) { this.previousHash = previousHash; }

    public String getRecordHash() { return recordHash; }
    public void setRecordHash(String recordHash) { this.recordHash = recordHash; }
}
