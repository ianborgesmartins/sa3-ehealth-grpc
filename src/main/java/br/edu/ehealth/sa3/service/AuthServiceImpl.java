package br.edu.ehealth.sa3.service;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.model.ProfessionalProfile;
import br.edu.ehealth.sa3.proto.AuthRequest;
import br.edu.ehealth.sa3.proto.AuthResponse;
import br.edu.ehealth.sa3.proto.AuthServiceGrpc;
import br.edu.ehealth.sa3.repository.EHealthHospitalRepository;
import br.edu.ehealth.sa3.security.JwtService;
import br.edu.ehealth.sa3.security.PrincipalContext;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

import java.util.Optional;

/**
 * Serviço gRPC de Autenticação: valida credenciais hospitalares e emite JWT assinado.
 */
public class AuthServiceImpl extends AuthServiceGrpc.AuthServiceImplBase {
    private final EHealthHospitalRepository repository;
    private final JwtService jwtService;
    private final AuditTrailService auditTrailService;

    public AuthServiceImpl(
            EHealthHospitalRepository repository,
            JwtService jwtService,
            AuditTrailService auditTrailService) {
        this.repository = repository;
        this.jwtService = jwtService;
        this.auditTrailService = auditTrailService;
    }

    @Override
    public void authenticate(AuthRequest request, StreamObserver<AuthResponse> responseObserver) {
        PrincipalContext caller = PrincipalContext.CONTEXT_KEY.get();
        String originIp = caller != null ? caller.originIp() : "unknown";
        String originNode = caller != null ? caller.originNode() : "unknown-node";

        Optional<ProfessionalProfile> optProfile = repository.findProfessional(request.getProfessionalId());
        if (optProfile.isEmpty() || !optProfile.get().password().equals(request.getPassword())) {
            String reason = "Credenciais inválidas para profissional: " + request.getProfessionalId();
            auditTrailService.recordEvent(
                    request.getProfessionalId(), "NONE", "AuthService/Authenticate",
                    "-", originIp, originNode, "DENIED_AUTH", reason);
            responseObserver.onError(Status.UNAUTHENTICATED.withDescription(reason).asRuntimeException());
            return;
        }

        ProfessionalProfile profile = optProfile.get();
        JwtService.IssuedToken issued = jwtService.generateToken(profile);

        auditTrailService.recordEvent(
                profile.professionalId(), profile.role(), "AuthService/Authenticate",
                "JWT_ISSUED", originIp, originNode, "SUCCESS",
                "Token JWT emitido para setor " + profile.department());

        AuthResponse response = AuthResponse.newBuilder()
                .setJwtToken(issued.token())
                .setProfessionalId(profile.professionalId())
                .setRole(profile.role())
                .setDepartment(profile.department())
                .setShiftStartHour(profile.shiftStartHour())
                .setShiftEndHour(profile.shiftEndHour())
                .setExpiresAtEpochMs(issued.expiresAtEpochMs())
                .build();

        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }
}
