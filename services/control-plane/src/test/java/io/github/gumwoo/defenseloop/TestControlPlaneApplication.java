package io.github.gumwoo.defenseloop;

import org.springframework.boot.SpringApplication;

public class TestControlPlaneApplication {

    public static void main(String[] args) {
        SpringApplication.from(ControlPlaneApplication::main)
                .with(TestcontainersConfiguration.class, LocalSamples.class, AwsSamples.class)
                .run(args);
    }
}
