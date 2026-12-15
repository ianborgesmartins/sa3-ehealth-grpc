package br.edu.ehealth.sa3.interceptor;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.model.MedicalRecord;
import br.edu.ehealth.sa3.proto.AuditQueryRequest;
import br.edu.ehealth.sa3.proto.GetRecordRequest;
import br.edu.ehealth.sa3.proto.UpdateRecordRequest;
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.AbacPolicyEngine;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Action;
import br.edu.ehealth.sa3.security.AbacPolicyEngine.Decision;
import br.edu.ehealth.sa3.security.PrincipalContext;
import io.grpc.ForwardingServerCallListener;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.function.IntSupplier;

/**
 * Interceptador gRPC de Autorização ABAC (SA3 - Nível 2):
 * Inspeciona o payload Protobuf deserializado em onMessage(), avalia atributos do sujeito,
 * do prontuário e da janela de plantão, bloqueia acessos indevidos antes do serviço de negócio
 * e registra toda tentativa negada na trilha de auditoria imutável.
 */
public class AbacAuthorizationInterceptor implements ServerInterceptor {
    private final AbacPolicyEngine policyEngine;
    private final EHealthHospitalRepository repository;
    private final AuditTrailService auditTrailService;
    private final IntSupplier currentHourSupplier;

    public AbacAuthorizationInterceptor(
            AbacPolicyEngine policyEngine,
            EHealthHospitalRepository repository,
            AuditTrailService auditTrailService) {
        this(policyEngine, repository, auditTrailService, AbacAuthorizationInterceptor::resolveHospitalHour);
    }

    public AbacAuthorizationInterceptor(
            AbacPolicyEngine policyEngine,
            EHealthHospitalRepository repository,
            AuditTrailService auditTrailService,
            IntSupplier currentHourSupplier) {
        this.policyEngine = policyEngine;
        this.repository = repository;
        this.auditTrailService = auditTrailService;
        this.currentHourSupplier = currentHourSupplier;
    }

    private static int resolveHospitalHour() {
        String simulatedHour = System.getenv("HOSPITAL_SIMULATED_HOUR");
        if (simulatedHour != null && !simulatedHour.isBlank()) {
            return Integer.parseInt(simulatedHour.trim());
        }
        return ZonedDateTime.now(ZoneId.of("America/Sao_Paulo")).getHour();
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> serverCall,
            Metadata metadata,
            ServerCallHandler<ReqT, RespT> next) {

        String methodName = serverCall.getMethodDescriptor().getFullMethodName();
        PrincipalContext principal = PrincipalContext.CONTEXT_KEY.get();
        ServerCall.Listener<ReqT> delegate = next.startCall(serverCall, metadata);

        return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(delegate) {
            private boolean closedByPolicy = false;

            @Override
            public void onMessage(ReqT message) {
                Decision decision = evaluateRequest(message, principal);
                String resourceId = extractResourceId(message);

                if (!decision.permitted()) {
                    closedByPolicy = true;
                    String userId = principal != null ? principal.professionalId() : "ANONYMOUS";
                    String role = principal != null ? principal.role() : "NONE";
                    String ip = principal != null ? principal.originIp() : "unknown";
                    String node = principal != null ? principal.originNode() : "unknown-node";

                    auditTrailService.recordEvent(
                            userId, role, methodName, resourceId, ip, node, "DENIED_ABAC", decision.reason());

                    serverCall.close(Status.PERMISSION_DENIED.withDescription(decision.reason()), new Metadata());
                    return;
                }

                super.onMessage(message);
            }

            @Override
            public void onHalfClose() {
                if (!closedByPolicy) {
                    super.onHalfClose();
                }
            }

            @Override
            public void onReady() {
                if (!closedByPolicy) {
                    super.onReady();
                }
            }
        };
    }

    private Decision evaluateRequest(Object message, PrincipalContext principal) {
        int currentHour = currentHourSupplier.getAsInt();

        if (message instanceof GetRecordRequest req) {
            MedicalRecord record = repository.findRecord(req.getPatientId()).orElse(null);
            return policyEngine.evaluate(principal, record, Action.READ_RECORD, currentHour);
        }

        if (message instanceof UpdateRecordRequest req) {
            MedicalRecord record = repository.findRecord(req.getPatientId()).orElse(null);
            boolean modifyingClinicalFields = !req.getDiagnosis().isBlank() || !req.getPrescription().isBlank();
            Action action = modifyingClinicalFields ? Action.WRITE_CLINICAL_RECORD : Action.WRITE_VITAL_SIGNS;
            return policyEngine.evaluate(principal, record, action, currentHour);
        }

        if (message instanceof AuditQueryRequest) {
            return policyEngine.evaluate(principal, null, Action.STREAM_AUDIT_LOGS, currentHour);
        }

        return Decision.deny("Tipo de requisição não autorizado pelo interceptador ABAC.");
    }

    private static String extractResourceId(Object message) {
        if (message instanceof GetRecordRequest req) {
            return req.getPatientId();
        }
        if (message instanceof UpdateRecordRequest req) {
            return req.getPatientId();
        }
        if (message instanceof AuditQueryRequest) {
            return "AUDIT_TRAIL";
        }
        return "-";
    }
}
