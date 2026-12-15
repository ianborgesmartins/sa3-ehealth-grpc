package br.edu.ehealth.sa3.service;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.model.AuditRecord;
import br.edu.ehealth.sa3.model.MedicalRecord;
import br.edu.ehealth.sa3.proto.AuditLogEntry;
import br.edu.ehealth.sa3.proto.AuditQueryRequest;
import br.edu.ehealth.sa3.proto.GetRecordRequest;
import br.edu.ehealth.sa3.proto.MedicalRecordResponse;
import br.edu.ehealth.sa3.proto.MedicalRecordServiceGrpc;
import br.edu.ehealth.sa3.proto.UpdateRecordRequest;
import br.edu.ehealth.sa3.proto.UpdateRecordResponse;
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.PrincipalContext;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Serviço gRPC de Prontuários Eletrônicos e Rastreabilidade (SA3 - Leitura, Escrita e Streaming de Auditoria).
 */
public class MedicalRecordServiceImpl extends MedicalRecordServiceGrpc.MedicalRecordServiceImplBase {
    private final EHealthHospitalRepository repository;
    private final AuditTrailService auditTrailService;

    public MedicalRecordServiceImpl(EHealthHospitalRepository repository, AuditTrailService auditTrailService) {
        this.repository = repository;
        this.auditTrailService = auditTrailService;
    }

    @Override
    public void getRecord(GetRecordRequest request, StreamObserver<MedicalRecordResponse> responseObserver) {
        PrincipalContext principal = PrincipalContext.CONTEXT_KEY.get();
        Optional<MedicalRecord> optRecord = repository.findRecord(request.getPatientId());

        if (optRecord.isEmpty()) {
            responseObserver.onError(Status.NOT_FOUND
                    .withDescription("Prontuário não encontrado: " + request.getPatientId())
                    .asRuntimeException());
            return;
        }

        MedicalRecord record = optRecord.get();
        auditTrailService.recordEvent(
                principal.professionalId(),
                principal.role(),
                "MedicalRecordService/GetRecord",
                record.getPatientId(),
                principal.originIp(),
                principal.originNode(),
                "SUCCESS",
                "Leitura autorizada via ABAC");

        responseObserver.onNext(toProtoResponse(record));
        responseObserver.onCompleted();
    }

    @Override
    public void updateRecord(UpdateRecordRequest request, StreamObserver<UpdateRecordResponse> responseObserver) {
        PrincipalContext principal = PrincipalContext.CONTEXT_KEY.get();
        Optional<MedicalRecord> optRecord = repository.findRecord(request.getPatientId());

        if (optRecord.isEmpty()) {
            responseObserver.onError(Status.NOT_FOUND
                    .withDescription("Prontuário não encontrado: " + request.getPatientId())
                    .asRuntimeException());
            return;
        }

        MedicalRecord record = optRecord.get();
        String now = Instant.now().toString();
        record.updateClinicalData(
                request.getDiagnosis(),
                request.getPrescription(),
                request.getVitalSigns(),
                principal.professionalId(),
                now);

        auditTrailService.recordEvent(
                principal.professionalId(),
                principal.role(),
                "MedicalRecordService/UpdateRecord",
                record.getPatientId(),
                principal.originIp(),
                principal.originNode(),
                "SUCCESS",
                "Atualização clínica registrada");

        UpdateRecordResponse response = UpdateRecordResponse.newBuilder()
                .setSuccess(true)
                .setMessage("Prontuário atualizado com sucesso por " + principal.professionalId())
                .setUpdatedRecord(toProtoResponse(record))
                .build();

        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }

    @Override
    public void streamAuditLogs(AuditQueryRequest request, StreamObserver<AuditLogEntry> responseObserver) {
        PrincipalContext principal = PrincipalContext.CONTEXT_KEY.get();
        boolean chainValid = !request.getVerifyHashChain() || auditTrailService.verifyHashChainIntegrity();

        auditTrailService.recordEvent(
                principal.professionalId(),
                principal.role(),
                "MedicalRecordService/StreamAuditLogs",
                "AUDIT_TRAIL",
                principal.originIp(),
                principal.originNode(),
                "SUCCESS",
                "Streaming de auditoria iniciado (integridade=" + chainValid + ")");

        List<AuditRecord> snapshot = auditTrailService.getAllRecords();
        for (AuditRecord rec : snapshot) {
            if (!request.getFilterUserId().isBlank() && !request.getFilterUserId().equals(rec.getUserId())) {
                continue;
            }
            if (!request.getFilterOutcome().isBlank() && !request.getFilterOutcome().equals(rec.getOutcome())) {
                continue;
            }

            AuditLogEntry entry = AuditLogEntry.newBuilder()
                    .setSequenceNumber(rec.getSequenceNumber())
                    .setLogicalTimestamp(rec.getLogicalTimestamp())
                    .setPhysicalTimestamp(rec.getPhysicalTimestamp())
                    .setUserId(rec.getUserId())
                    .setRole(rec.getRole())
                    .setOperation(rec.getOperation())
                    .setResourceId(rec.getResourceId())
                    .setOriginIp(rec.getOriginIp())
                    .setOriginNode(rec.getOriginNode())
                    .setOutcome(rec.getOutcome())
                    .setReason(rec.getReason())
                    .setPreviousHash(rec.getPreviousHash())
                    .setRecordHash(rec.getRecordHash())
                    .setChainVerified(chainValid)
                    .build();
            responseObserver.onNext(entry);
        }

        responseObserver.onCompleted();
    }

    private static MedicalRecordResponse toProtoResponse(MedicalRecord record) {
        return MedicalRecordResponse.newBuilder()
                .setPatientId(record.getPatientId())
                .setPatientName(record.getPatientName())
                .setDepartment(record.getDepartment())
                .setAttendingDoctorId(record.getAttendingDoctorId())
                .setDiagnosis(record.getDiagnosis())
                .setPrescription(record.getPrescription())
                .setVitalSigns(record.getVitalSigns())
                .setLastUpdatedBy(record.getLastUpdatedBy())
                .setLastUpdatedAt(record.getLastUpdatedAt())
                .build();
    }
}
