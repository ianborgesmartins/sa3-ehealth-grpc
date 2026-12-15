package br.edu.ehealth.sa3.interceptor;

import br.edu.ehealth.sa3.audit.AuditTrailService;
import br.edu.ehealth.sa3.security.JwtService;
import br.edu.ehealth.sa3.security.PrincipalContext;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.jsonwebtoken.JwtException;

import java.net.SocketAddress;

/**
 * Interceptador gRPC de Autenticação (SA3 - Nível 1):
 * Extrai e valida o token JWT do cabeçalho 'authorization' nos metadados RPC,
 * captura o IP/nó de origem e propaga o PrincipalContext autenticado.
 */
public class JwtAuthServerInterceptor implements ServerInterceptor {
    public static final Metadata.Key<String> AUTHORIZATION_KEY =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
    public static final Metadata.Key<String> ORIGIN_NODE_KEY =
            Metadata.Key.of("x-node-id", Metadata.ASCII_STRING_MARSHALLER);

    private static final String AUTH_METHOD = "ehealth.sa3.AuthService/Authenticate";

    private final JwtService jwtService;
    private final AuditTrailService auditTrailService;

    public JwtAuthServerInterceptor(JwtService jwtService, AuditTrailService auditTrailService) {
        this.jwtService = jwtService;
        this.auditTrailService = auditTrailService;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> serverCall,
            Metadata metadata,
            ServerCallHandler<ReqT, RespT> next) {

        String methodName = serverCall.getMethodDescriptor().getFullMethodName();
        String originIp = extractOriginIp(serverCall.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR));
        String originNode = metadata.get(ORIGIN_NODE_KEY);
        if (originNode == null || originNode.isBlank()) {
            originNode = "external-client";
        }

        // Endpoint de login não exige JWT prévio, mas carrega IP/nó no contexto para auditoria
        if (AUTH_METHOD.equals(methodName)) {
            PrincipalContext anonContext = new PrincipalContext(
                    "ANONYMOUS", "NONE", "NONE", 0, 24, java.util.Set.of(), originIp, originNode);
            Context ctx = Context.current().withValue(PrincipalContext.CONTEXT_KEY, anonContext);
            return Contexts.interceptCall(ctx, serverCall, metadata, next);
        }

        String authHeader = metadata.get(AUTHORIZATION_KEY);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            String reason = "Token JWT ausente ou formato Bearer inválido nos metadados RPC.";
            auditTrailService.recordEvent(
                    "ANONYMOUS", "NONE", methodName, "-", originIp, originNode, "DENIED_AUTH", reason);
            serverCall.close(Status.UNAUTHENTICATED.withDescription(reason), new Metadata());
            return new ServerCall.Listener<>() {};
        }

        String rawToken = authHeader.substring("Bearer ".length()).trim();
        try {
            PrincipalContext principal = jwtService.validateAndExtract(rawToken, originIp, originNode);
            Context ctx = Context.current().withValue(PrincipalContext.CONTEXT_KEY, principal);
            return Contexts.interceptCall(ctx, serverCall, metadata, next);
        } catch (JwtException | IllegalArgumentException ex) {
            String reason = "Token JWT inválido ou expirado: " + ex.getMessage();
            auditTrailService.recordEvent(
                    "ANONYMOUS", "NONE", methodName, "-", originIp, originNode, "DENIED_AUTH", reason);
            serverCall.close(Status.UNAUTHENTICATED.withDescription(reason), new Metadata());
            return new ServerCall.Listener<>() {};
        }
    }

    private static String extractOriginIp(SocketAddress remoteAddr) {
        if (remoteAddr == null) {
            return "unknown";
        }
        String raw = remoteAddr.toString();
        return raw.startsWith("/") ? raw.substring(1) : raw;
    }
}
