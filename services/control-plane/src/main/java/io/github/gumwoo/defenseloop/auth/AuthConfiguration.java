package io.github.gumwoo.defenseloop.auth;

import static io.github.gumwoo.defenseloop.auth.Role.AUDITOR;
import static io.github.gumwoo.defenseloop.auth.Role.SECURITY_OPERATOR;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.RequestCacheConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/** 로그인과 접근 규칙. 이유는 docs/design/console-login.md. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthProperties.class)
class AuthConfiguration {

    static final String SESSION_PATH = "/api/session";

    /**
     * 콘솔 정적 파일(Next.js 정적 export 결과). 로그인 화면도 여기 있으므로 로그인 없이 받는다. 데이터는 모두 /api로 받는다.
     *
     * <p>어느 경로든 열지 않고 export가 만드는 이름만 연다. 나중에 /api 밖에 GET API가 생겨도 여기 걸리지 않는다.
     */
    static final String[] CONSOLE_FILES = {"/", "/index.html", "/index.txt", "/__next.*", "/_next/**"};

    /** 헬스 체크와 Prometheus는 Pod IP로 부르고 로그인하지 않는다. 무엇을 여는지는 management.endpoints 설정이 정한다. */
    @Bean
    @Order(1)
    SecurityFilterChain actuator() {
        return new DefaultSecurityFilterChain(PathPatternRequestMatcher.pathPattern("/actuator/**"));
    }

    /**
     * 콘솔 주소가 아닌 이름으로 온 요청은 로그인도 받지 않는다.
     *
     * <p>쿠키는 포트를 구분하지 않는다. 실습 앱이 뜨는 주소에서 로그인하면 세션 쿠키가 실습 앱에도 전송된다. HttpSecurity로 만들면 거절하면서도 요청 캐시와 CSRF 토큰
     * 때문에 세션 쿠키를 만들어서, 거절만 하는 필터 하나를 쓴다.
     */
    @Bean
    @Order(2)
    SecurityFilterChain otherHosts(AuthProperties properties) {
        return new DefaultSecurityFilterChain(
                request -> !properties.consoleHost().equals(request.getServerName()),
                (request, response, chain) -> ((HttpServletResponse) response).sendError(HttpStatus.FORBIDDEN.value()));
    }

    @Bean
    @Order(3)
    SecurityFilterChain console(HttpSecurity http) {
        return http.authorizeHttpRequests(requests -> requests.requestMatchers(SESSION_PATH)
                        .permitAll()
                        .requestMatchers(HttpMethod.GET, CONSOLE_FILES)
                        .permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/**")
                        .hasAnyRole(SECURITY_OPERATOR.name(), AUDITOR.name())
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/response-plans/*/approve",
                                "/api/response-plans/*/reject",
                                "/api/incidents/*/close")
                        .hasRole(SECURITY_OPERATOR.name())
                        .anyRequest()
                        .denyAll())
                .formLogin(login -> login.loginProcessingUrl(SESSION_PATH)
                        .successHandler((request, response, user) -> response.setStatus(HttpStatus.NO_CONTENT.value()))
                        .failureHandler(
                                (request, response, failure) -> response.setStatus(HttpStatus.UNAUTHORIZED.value())))
                .logout(logout -> logout.logoutRequestMatcher(
                                PathPatternRequestMatcher.pathPattern(HttpMethod.DELETE, SESSION_PATH))
                        .logoutSuccessHandler(new HttpStatusReturningLogoutSuccessHandler(HttpStatus.NO_CONTENT)))
                // 로그인 화면은 콘솔이 그린다. 진입점을 정하면 Spring Security가 만드는 로그인 페이지도 생기지 않는다.
                .exceptionHandling(
                        errors -> errors.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .requestCache(RequestCacheConfigurer::disable)
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens()))
                // 세션을 읽기 전에 둔다. 여기서 끝낸 세션의 요청은 로그인하지 않은 요청이 된다.
                .addFilterBefore(new IdleSessionFilter(System::currentTimeMillis), SecurityContextHolderFilter.class)
                .build();
    }

    /**
     * CSRF 토큰은 기본값대로 세션에 두고 GET /api/session으로 준다. csrf.spa()는 토큰을 쿠키에 둬서 같은 호스트의 다른 포트가 읽을 수 있다.
     *
     * <p>기본 저장소는 토큰을 검사하려고 세션을 만들어, 거절할 POST에도 세션 쿠키를 준다. 그러면 다른 페이지가 보내는 요청마다 세션이 쌓인다. 세션은 토큰을 주는 GET
     * /api/session에서만 새로 만든다.
     */
    private static CsrfTokenRepository csrfTokens() {
        CsrfTokenRepository sessions = new HttpSessionCsrfTokenRepository();
        RequestMatcher issuing = PathPatternRequestMatcher.pathPattern(HttpMethod.GET, SESSION_PATH);
        return new CsrfTokenRepository() {
            @Override
            public CsrfToken generateToken(HttpServletRequest request) {
                return sessions.generateToken(request);
            }

            @Override
            public void saveToken(CsrfToken token, HttpServletRequest request, HttpServletResponse response) {
                if (request.getSession(false) != null || issuing.matches(request)) {
                    sessions.saveToken(token, request, response);
                }
            }

            @Override
            public CsrfToken loadToken(HttpServletRequest request) {
                return sessions.loadToken(request);
            }
        };
    }

    @Bean
    UserDetailsService accounts(AuthProperties properties) {
        return new InMemoryUserDetailsManager(properties.accounts().stream()
                .map(account -> User.withUsername(account.id())
                        .password(account.passwordHash())
                        .roles(account.role().name())
                        .build())
                .toArray(UserDetails[]::new));
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }
}
