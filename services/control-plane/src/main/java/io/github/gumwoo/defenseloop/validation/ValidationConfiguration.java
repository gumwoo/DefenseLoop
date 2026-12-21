package io.github.gumwoo.defenseloop.validation;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ValidationConfiguration.Properties.class)
class ValidationConfiguration {

    /** @param templates 허용 템플릿. 설정이 없으면 비어 있고, 그러면 모든 대응이 거절된다. */
    @ConfigurationProperties("defenseloop.validation")
    record Properties(@DefaultValue List<ResponseTemplate> templates) {}

    @Bean
    PlanValidator planValidator(Properties properties) {
        return new PlanValidator(properties.templates());
    }
}
