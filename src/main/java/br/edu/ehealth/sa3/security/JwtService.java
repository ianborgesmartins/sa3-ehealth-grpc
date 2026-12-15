package br.edu.ehealth.sa3.security;

import br.edu.ehealth.sa3.model.ProfessionalProfile;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Serviço responsável pela emissão e validação criptográfica (HS256) de tokens JWT
 * utilizando a API imutável do JJWT 0.12.x.
 */
public class JwtService {
    private static final String DEFAULT_SECRET =
            "EHealth-SA3-Distributed-Hospital-Secret-Key-256Bits-Minimum-Length!";
    private static final long TOKEN_TTL_MS = 3_600_000L; // 1 hora

    private final SecretKey signingKey;

    public JwtService() {
        this(System.getenv().getOrDefault("JWT_SECRET", DEFAULT_SECRET));
    }

    public JwtService(String secret) {
        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            throw new IllegalArgumentException("JWT secret deve possuir ao menos 32 bytes para HS256.");
        }
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
    }

    public record IssuedToken(String token, long expiresAtEpochMs) {}

    public IssuedToken generateToken(ProfessionalProfile profile) {
        long now = System.currentTimeMillis();
        long expiresAt = now + TOKEN_TTL_MS;

        String token = Jwts.builder()
                .subject(profile.professionalId())
                .issuer("sa3-ehealth-auth")
                .issuedAt(new Date(now))
                .expiration(new Date(expiresAt))
                .claim("role", profile.role())
                .claim("department", profile.department())
                .claim("shiftStartHour", profile.shiftStartHour())
                .claim("shiftEndHour", profile.shiftEndHour())
                .claim("assignedPatients", List.copyOf(profile.assignedPatients()))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();

        return new IssuedToken(token, expiresAt);
    }

    public PrincipalContext validateAndExtract(String token, String originIp, String originNode) {
        Claims claims = Jwts.parser()
                .verifyWith(signingKey)
                .requireIssuer("sa3-ehealth-auth")
                .build()
                .parseSignedClaims(token)
                .getPayload();

        String professionalId = claims.getSubject();
        String role = claims.get("role", String.class);
        String department = claims.get("department", String.class);
        Integer shiftStart = claims.get("shiftStartHour", Integer.class);
        Integer shiftEnd = claims.get("shiftEndHour", Integer.class);

        @SuppressWarnings("unchecked")
        List<String> patientsList = claims.get("assignedPatients", List.class);
        Set<String> assignedPatients = patientsList == null ? Set.of() : new HashSet<>(patientsList);

        return new PrincipalContext(
                professionalId,
                role,
                department,
                shiftStart != null ? shiftStart : 0,
                shiftEnd != null ? shiftEnd : 24,
                assignedPatients,
                originIp,
                originNode
        );
    }
}
