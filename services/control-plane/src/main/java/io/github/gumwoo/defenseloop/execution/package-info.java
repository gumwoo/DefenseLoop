/** WAF·GitOps·NetworkPolicy 어댑터와 reconcile. 검증을 통과한 계획만 받는다. */
@ApplicationModule(allowedDependencies = {"validation", "kubernetes", "aws"})
package io.github.gumwoo.defenseloop.execution;

import org.springframework.modulith.ApplicationModule;
