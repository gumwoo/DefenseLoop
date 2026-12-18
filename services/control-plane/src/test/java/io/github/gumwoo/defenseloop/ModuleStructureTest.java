package io.github.gumwoo.defenseloop;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

class ModuleStructureTest {

    @Test
    void modulesRespectAllowedDependencies() {
        ApplicationModules.of(ControlPlaneApplication.class).verify();
    }
}
