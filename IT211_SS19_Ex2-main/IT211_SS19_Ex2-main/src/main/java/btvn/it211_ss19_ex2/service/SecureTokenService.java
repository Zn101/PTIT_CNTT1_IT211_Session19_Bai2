package btvn.it211_ss19_ex2.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.concurrent.TimeUnit;

public class SecureTokenService {

    private static final String ENV_SECRET_KEY_NAME = "JWT_SECRET_KEY";

    // Sửa lỗi: không dùng DAYS = 30 nữa, đổi thành MINUTES = 15
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        String secretKey = System.getenv(ENV_SECRET_KEY_NAME);

        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalStateException("Chưa cấu hình biến môi trường JWT_SECRET_KEY");
        }

        if (secretKey.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("JWT_SECRET_KEY phải có độ dài ít nhất 32 byte khi dùng HS256");
        }

        return Keys.hmacShaKeyFor(secretKey.getBytes(StandardCharsets.UTF_8));
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token);

            return true;
        } catch (Exception e) {
            System.out.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public Claims getClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public static void main(String[] args) {
        SecureTokenService service = new SecureTokenService();

        String username = "testUser";

        System.out.println("===== Tạo token hợp lệ =====");

        String validToken = service.generateAccessToken(username);

        System.out.println("Valid Token:");
        System.out.println(validToken);

        System.out.println("Valid Token status: " + service.validateToken(validToken));

        Claims claims = service.getClaims(validToken);

        long issuedAt = claims.getIssuedAt().getTime();
        long expiration = claims.getExpiration().getTime();
        long tokenLifeTime = expiration - issuedAt;

        System.out.println("Issued At: " + claims.getIssuedAt());
        System.out.println("Expiration: " + claims.getExpiration());
        System.out.println("Token lifetime milliseconds: " + tokenLifeTime);
        System.out.println("Expected lifetime milliseconds: " + TimeUnit.MINUTES.toMillis(15));

        if (tokenLifeTime == TimeUnit.MINUTES.toMillis(15)) {
            System.out.println("Kết quả: Token hợp lệ có thời hạn đúng 15 phút.");
        } else {
            System.out.println("Kết quả: Token chưa đúng thời hạn 15 phút.");
        }

        System.out.println();
        System.out.println("===== Mô phỏng attacker tạo token giả mạo =====");

        String badSecretKey = "AnEasilyGuessedKeyThatIsDifferent12345";
        Key attackerKey = Keys.hmacShaKeyFor(badSecretKey.getBytes(StandardCharsets.UTF_8));

        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Forged Admin Token:");
        System.out.println(forgedToken);

        boolean forgedTokenStatus = service.validateToken(forgedToken);

        System.out.println("Forged Token status: " + forgedTokenStatus);

        if (!forgedTokenStatus) {
            System.out.println("Kết quả: Hệ thống đã từ chối token giả mạo vì secret key không chính xác.");
        } else {
            System.out.println("Kết quả: Có lỗi bảo mật, token giả mạo vẫn được chấp nhận.");
        }
    }
}