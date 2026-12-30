plugins {
    java
    id("org.springframework.boot") version "4.2.1"
    id("io.spring.dependency-management") version "1.1.7"
    id("com.diffplug.spotless") version "8.12.0"
    id("org.jsonschema2pojo") version "1.3.3"
}

group = "io.github.gumwoo"
version = "0.0.1-SNAPSHOT"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

repositories {
    mavenCentral()
}

extra["springModulithVersion"] = "2.2.0"

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    implementation("org.springframework.boot:spring-boot-starter-flyway")
    implementation("org.springframework.boot:spring-boot-starter-jdbc")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.flywaydb:flyway-database-postgresql")
    implementation("org.springframework.modulith:spring-modulith-starter-core")
    implementation("org.springframework.modulith:spring-modulith-starter-jdbc")
    implementation("com.networknt:json-schema-validator:3.0.9")
    // AWS API 요청의 서명과 자격 증명. 서비스별 클라이언트는 쓰지 않는다(docs/adr/ADR-004-aws-raw-json.md).
    implementation(platform("software.amazon.awssdk:bom:2.61.5"))
    implementation("software.amazon.awssdk:auth")
    runtimeOnly("org.postgresql:postgresql")
    testImplementation("org.springframework.boot:spring-boot-starter-security-test")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testImplementation("org.springframework.boot:spring-boot-testcontainers")
    // 콘솔 API의 OpenAPI 문서를 테스트에서만 만든다. 실행 jar에는 들어가지 않는다.
    testImplementation("org.springdoc:springdoc-openapi-starter-webmvc-api:3.3.0")
    testImplementation("org.springframework.modulith:spring-modulith-starter-test")
    testImplementation("org.testcontainers:testcontainers-junit-jupiter")
    testImplementation("org.testcontainers:testcontainers-postgresql")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    // 이 PC에서 AWS에 붙을 때만 쓴다. 프로필의 aws login 세션과 역할 전환(role_arn)을 SDK가 이 모듈로 읽는다. EKS의 Pod Identity에는 필요 없다.
    testRuntimeOnly("software.amazon.awssdk:signin")
    testRuntimeOnly("software.amazon.awssdk:sts")
}

dependencyManagement {
    imports {
        mavenBom("org.springframework.modulith:spring-modulith-bom:${property("springModulithVersion")}")
    }
}

// 계약(contracts/)이 기준이다. Java 타입은 빌드할 때마다 생성하고 커밋하지 않는다.
jsonSchema2Pojo {
    setSource(files("../../contracts"))
    targetPackage = "io.github.gumwoo.defenseloop.contract"
    includeAdditionalProperties = false
    useTitleAsClassname = true
}

// 검증기가 실행 중에 계약 스키마를 읽는다.
tasks.processResources {
    from("../../contracts") {
        include("*.schema.json")
        into("contracts")
    }
    // 허용 템플릿과 정상 요청에 걸린 규칙(docs/design/rule-planning.md).
    from("../../policies") {
        into("policies")
    }
    // 재검증에 보내는 정상·위험 요청 세트(docs/design/reverification.md).
    from("../../waf/requests/generated") {
        into("requests")
    }
}

spotless {
    java {
        palantirJavaFormat("2.103.0")
        removeUnusedImports()
        targetExclude("build/**")
    }
}

tasks.withType<Test> {
    useJUnitPlatform()
    // 셸에서 켜 둔 채 테스트를 돌려도 인터넷으로 나가거나 테스트의 WAF 로그로 사건을 만들거나 테스트의 사건을 분석하지 않게 한다.
    environment("DEFENSELOOP_COLLECTOR_ENABLED", "false")
    environment("DEFENSELOOP_DETECTION_ENABLED", "false")
    environment("DEFENSELOOP_ANALYSIS_RULES_ENABLED", "false")
    environment("DEFENSELOOP_ANALYSIS_AGENT_URL", "false") // 주소 대신 false면 꺼진다.
    // 설계 문서의 표, 계약 예시, 비밀번호 생성 스크립트, 콘솔 API 문서, 로컬 Coraza 설정, 통신 시험용 서비스, 네트워크 정책 실행기의 권한, 허용 템플릿, 측정 기록, 평가 정답 세트, 학습 레코드를 쓰는 테스트가 있다. 그 파일만 바뀌어도 다시 돌린다.
    inputs.dir("../../docs/design")
    inputs.dir("../../contracts")
    inputs.file("../../scripts/console-login.py")
    inputs.file("../../apps/console/src/generated/openapi.json")
    inputs.file("../../deploy/overlays/local/coraza.yaml")
    inputs.file("../../deploy/overlays/local/coraza-run.sh")
    inputs.dir("../../deploy/base/shop")
    inputs.dir("../../deploy/base/network-policy-executor")
    inputs.dir("../../deploy/overlays/local/shop")
    inputs.dir("../../policies")
    inputs.dir("../../experiments/probe-coraza-policy-reload/results")
    inputs.file("../../experiments/probe-aws-waf-request-set/results/requests.jsonl")
    inputs.file("../../experiments/probe-aws-waf-request-set/results-v1/block/env.json")
    inputs.file("../../infra/terraform/mini-stack/request-form-rules.json")
    inputs.dir("../../experiments/run-eval-v1-local/results")
    inputs.dir("../../experiments/run-train-v1-local/results")
    inputs.dir("../../experiments/run-types-v1-local/results")
    inputs.dir("../../experiments/run-pairs-v1-local/results")
    inputs.dir("../../eval/golden-v1")
    inputs.dir("../../training/s1-v2")
    inputs.dir("../../training/s1-v3")
    inputs.dir("../../training/s1-v4")
}
