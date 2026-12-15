package br.edu.ehealth.sa3.client;

import br.edu.ehealth.sa3.interceptor.JwtAuthServerInterceptor;
import io.grpc.CallCredentials;
import io.grpc.Metadata;
import io.grpc.Status;

import java.util.concurrent.Executor;

/**
 * CallCredentials gRPC responsável por anexar o token JWT (Bearer) e o identificador
 * do nó cliente nos metadados (headers) de cada chamada RPC.
 */
public class JwtClientCallCredentials extends CallCredentials {
    private final String jwtToken;
    private final String originNodeId;

    public JwtClientCallCredentials(String jwtToken, String originNodeId) {
        this.jwtToken = jwtToken;
        this.originNodeId = originNodeId;
    }

    @Override
    public void applyRequestMetadata(RequestInfo requestInfo, Executor appExecutor, MetadataApplier applier) {
        appExecutor.execute(() -> {
            try {
                Metadata headers = new Metadata();
                if (jwtToken != null && !jwtToken.isBlank()) {
                    headers.put(JwtAuthServerInterceptor.AUTHORIZATION_KEY, "Bearer " + jwtToken);
                }
                if (originNodeId != null && !originNodeId.isBlank()) {
                    headers.put(JwtAuthServerInterceptor.ORIGIN_NODE_KEY, originNodeId);
                }
                applier.apply(headers);
            } catch (Throwable t) {
                applier.fail(Status.UNAUTHENTICATED.withCause(t));
            }
        });
    }
}
