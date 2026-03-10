package com.oauthserver.app.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;

/**
 * Pool for the SSE broadcast. Deliberately small, with a {@code DiscardOldestPolicy}: dropping
 * a frame on the dashboard is always better than slowing down token issuance. The broadcast
 * used to run synchronously on the token-issuing thread, so a single slow SSE consumer could
 * stall {@code /token} — while holding a row lock at the same time.
 */
@Configuration
@EnableAsync
public class AsyncConfig {

    @Bean("sseExecutor")
    public Executor sseExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(2);
        executor.setQueueCapacity(100);
        executor.setThreadNamePrefix("sse-broadcast-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.DiscardOldestPolicy());
        executor.initialize();
        return executor;
    }
}
