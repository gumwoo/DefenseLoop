# control-plane 앱(역할 세 개가 같은 이미지를 쓴다)과 콘솔. 저장소 루트에서 만든다: just images
FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS console
WORKDIR /src
COPY package.json package-lock.json ./
COPY apps/console/package.json apps/console/
RUN npm ci --workspace apps/console
COPY apps/console apps/console
RUN cd apps/console && npx next build

FROM eclipse-temurin:21.0.13.1_2-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630 AS app
WORKDIR /src/services/control-plane
COPY services/control-plane/gradlew services/control-plane/build.gradle.kts services/control-plane/settings.gradle.kts ./
COPY services/control-plane/gradle gradle
RUN ./gradlew --no-daemon dependencies --configuration runtimeClasspath -q >/dev/null
# 빌드할 때 넣는 계약, 허용 템플릿, 재검증 요청 세트(build.gradle.kts의 processResources).
COPY contracts /src/contracts
COPY policies /src/policies
COPY waf/requests/generated /src/waf/requests/generated
COPY services/control-plane/src/main src/main
RUN ./gradlew --no-daemon bootJar && java -Djarmode=tools -jar build/libs/control-plane-0.0.1-SNAPSHOT.jar extract --destination /app

FROM eclipse-temurin:21.0.13.1_2-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7
COPY --from=app /app/lib /app/lib
COPY --from=app /app/control-plane-0.0.1-SNAPSHOT.jar /app/control-plane.jar
COPY --from=console /src/apps/console/out /app/console
WORKDIR /app
# 이름이 없는 번호를 쓴다. 이 번호가 가진 파일이 없어서 이미지 안의 어떤 파일도 고칠 수 없다.
USER 10001:10001
EXPOSE 8080
# 쓰는 곳은 /tmp(톰캣)뿐이다. 읽기 전용 루트로 띄울 때 /tmp만 붙인다.
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-jar", "control-plane.jar"]
