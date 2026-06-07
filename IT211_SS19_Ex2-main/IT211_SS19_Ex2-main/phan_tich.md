# Vận dụng cơ bản: Access Token bị lộ - Hậu quả và cách phòng tránh

## Phần 1: Phân tích logic

### 1. Phân tích tổng quan đoạn code `InsecureTokenService`

Đoạn code `InsecureTokenService` có nhiệm vụ tạo và kiểm tra Access Token bằng JSON Web Token. Khi người dùng đăng nhập thành công, hệ thống gọi phương thức `generateAccessToken(String username)` để tạo token. Token này chứa thông tin người dùng ở phần `subject`, thời điểm phát hành ở `issuedAt` và thời điểm hết hạn ở `expiration`.

Khi người dùng gửi request đến các API được bảo vệ, hệ thống sẽ gọi phương thức `validateToken(String token)` để kiểm tra token có hợp lệ hay không. Nếu token được ký đúng secret key và chưa hết hạn, hệ thống trả về `true`. Ngược lại, nếu token sai chữ ký, hết hạn hoặc bị chỉnh sửa, hệ thống bắt lỗi và trả về `false`.

Tuy nhiên, đoạn code hiện tại tồn tại hai lỗ hổng bảo mật nghiêm trọng:

* Secret key bị hardcode trực tiếp trong mã nguồn.
* Access Token có thời gian sống quá dài, lên tới 30 ngày.

Hai lỗi này đặc biệt nguy hiểm trong hệ thống giao dịch chứng khoán, vì hệ thống này xử lý dữ liệu tài chính, tài khoản người dùng và các lệnh giao dịch có giá trị cao.

---

### 2. Lỗ hổng thứ nhất: Hardcode Secret Key

Trong đoạn code, secret key được khai báo trực tiếp như sau:

```java
private static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";
```

Đây là một lỗi bảo mật nghiêm trọng. Secret key là khóa bí mật dùng để ký và xác thực JWT. Khi hệ thống tạo token, token sẽ được ký bằng khóa này. Khi hệ thống kiểm tra token, nó cũng dùng chính khóa này để xác minh chữ ký.

Nếu secret key bị lộ, kẻ tấn công có thể tự tạo token giả mạo nhưng vẫn được hệ thống chấp nhận là hợp lệ. Ví dụ, kẻ tấn công có thể tạo token với subject là `admin` để mạo danh quản trị viên.

Việc hardcode secret key trong mã nguồn có thể khiến khóa bị lộ qua nhiều cách:

* Người khác truy cập được vào repository mã nguồn.
* Mã nguồn bị đẩy nhầm lên GitHub công khai.
* Nhân viên nội bộ sao chép hoặc làm lộ code.
* Ứng dụng bị reverse-engineering.
* Log, backup hoặc file build vô tình chứa thông tin nhạy cảm.

Trong đoạn code minh họa, phần nguy hiểm nhất là:

```java
Key realSecretKeyForAttacker = Keys.hmacShaKeyFor(HARDCODED_SECRET_KEY.getBytes());
String perfectlyForgedToken = Jwts.builder()
        .setSubject("admin")
        .setIssuedAt(new Date())
        .setExpiration(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)))
        .signWith(realSecretKeyForAttacker, SignatureAlgorithm.HS256)
        .compact();
```

Đoạn này mô phỏng trường hợp kẻ tấn công biết được secret key thật. Khi đó, họ có thể tạo một token giả mạo với subject là `admin`. Vì token này được ký bằng đúng secret key của hệ thống, phương thức `validateToken()` vẫn trả về `true`.

Hậu quả là hệ thống không thể phân biệt được token thật và token giả mạo.

---

### 3. Lỗ hổng thứ hai: Access Token hết hạn quá lâu

Trong đoạn code, thời gian sống của Access Token được cấu hình như sau:

```java
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

Sau đó, thời gian hết hạn được tính bằng:

```java
Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_DAYS, ChronoUnit.DAYS);
```

Điều này có nghĩa là mỗi Access Token có hiệu lực trong vòng 30 ngày.

Đây là khoảng thời gian quá dài đối với Access Token, đặc biệt trong hệ thống giao dịch chứng khoán. Access Token thường nên có thời gian sống ngắn, ví dụ 15 phút, để giảm thiểu rủi ro nếu token bị đánh cắp.

Nếu một Access Token sống tới 30 ngày và bị lộ, kẻ tấn công có thể sử dụng token đó trong suốt 30 ngày để truy cập hệ thống. Trong khoảng thời gian này, kẻ tấn công có thể:

* Xem thông tin tài khoản người dùng.
* Xem lịch sử giao dịch.
* Thực hiện lệnh mua hoặc bán chứng khoán trái phép.
* Thay đổi thông tin cá nhân.
* Truy cập dữ liệu nhạy cảm.
* Gây thiệt hại tài chính cho người dùng và công ty.

Thời gian token càng dài thì “cửa sổ tấn công” càng lớn. Nếu token chỉ sống 15 phút, rủi ro sẽ giảm đáng kể vì kẻ tấn công chỉ có một khoảng thời gian rất ngắn để khai thác token bị lộ.

---

### 4. Kịch bản tấn công có thể xảy ra

#### Kịch bản 1: Kẻ tấn công lấy được secret key

Nếu kẻ tấn công lấy được secret key bị hardcode trong mã nguồn, họ có thể tự tạo JWT hợp lệ. Họ có thể đặt subject là `admin` hoặc một người dùng có quyền cao.

Ví dụ:

```java
.setSubject("admin")
```

Sau đó, token giả mạo này được ký bằng đúng secret key. Khi gửi token đến hệ thống, phương thức `validateToken()` sẽ kiểm tra chữ ký và cho rằng token hợp lệ.

Hậu quả là kẻ tấn công có thể mạo danh quản trị viên, truy cập dữ liệu nhạy cảm hoặc thực hiện thao tác trái phép.

---

#### Kịch bản 2: Access Token của người dùng bị đánh cắp

Nếu Access Token của người dùng bị đánh cắp qua trình duyệt, log, mạng không an toàn hoặc phần mềm độc hại, kẻ tấn công có thể dùng token đó để truy cập hệ thống.

Vì token có thời hạn 30 ngày, kẻ tấn công có rất nhiều thời gian để khai thác. Trong hệ thống giao dịch chứng khoán, điều này có thể gây hậu quả nghiêm trọng như đặt lệnh giao dịch trái phép hoặc đánh cắp dữ liệu tài chính.

---

#### Kịch bản 3: Token giả mạo được hệ thống chấp nhận

Trong đoạn code, nếu kẻ tấn công biết được `HARDCODED_SECRET_KEY`, họ có thể tạo token giả mạo như sau:

```java
String perfectlyForgedToken = Jwts.builder()
        .setSubject("admin")
        .setIssuedAt(new Date())
        .setExpiration(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)))
        .signWith(realSecretKeyForAttacker, SignatureAlgorithm.HS256)
        .compact();
```

Sau đó, khi kiểm tra:

```java
service.validateToken(perfectlyForgedToken)
```

Kết quả có thể là `true`, vì token được ký bằng đúng secret key. Đây là hậu quả nghiêm trọng nhất của việc để lộ secret key.

---

### 5. Hậu quả nghiêm trọng

Hai lỗ hổng trên có thể gây ra nhiều hậu quả nguy hiểm:

* Kẻ tấn công có thể giả mạo người dùng hợp lệ.
* Kẻ tấn công có thể giả mạo quản trị viên.
* Dữ liệu tài chính và thông tin cá nhân bị lộ.
* Các lệnh giao dịch chứng khoán có thể bị thực hiện trái phép.
* Người dùng bị thiệt hại tài sản.
* Hệ thống mất uy tín và có thể vi phạm quy định bảo mật.
* Công ty có thể phải chịu trách nhiệm pháp lý nếu dữ liệu người dùng bị lộ.

Trong lĩnh vực chứng khoán, các lỗi bảo mật này đặc biệt nguy hiểm vì chỉ một token bị khai thác cũng có thể dẫn đến thiệt hại tài chính thực tế.

---

### 6. Hướng khắc phục

Để khắc phục hai lỗ hổng trên, cần thực hiện các thay đổi sau:

Thứ nhất, không hardcode secret key trong mã nguồn. Thay vào đó, secret key nên được lấy từ biến môi trường, ví dụ:

```java
System.getenv("JWT_SECRET_KEY");
```

Cách này giúp secret key không xuất hiện trực tiếp trong code, giảm nguy cơ bị lộ khi chia sẻ mã nguồn hoặc đẩy code lên Git.

Thứ hai, giảm thời gian sống của Access Token từ 30 ngày xuống 15 phút:

```java
private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;
```

và tính thời gian hết hạn bằng:

```java
Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
```

Thứ ba, hệ thống cần ghi log khi token không hợp lệ hoặc có dấu hiệu bị giả mạo. Việc ghi log giúp đội ngũ kỹ thuật phát hiện sớm các hành vi bất thường và xử lý kịp thời.

---

### 7. Kết luận

Đoạn code `InsecureTokenService` có hai lỗ hổng bảo mật chính: hardcode secret key và cấu hình Access Token hết hạn sau 30 ngày. Nếu bị khai thác, kẻ tấn công có thể tạo token giả mạo, mạo danh người dùng hoặc quản trị viên, truy cập dữ liệu nhạy cảm và thực hiện các hành vi trái phép trong hệ thống.

Để bảo mật hơn, cần lấy secret key từ biến môi trường thay vì hardcode trong mã nguồn, đồng thời giảm thời gian sống của Access Token xuống 15 phút. Cách làm này giúp hạn chế rủi ro khi token bị lộ và nâng cao độ an toàn cho hệ thống.
