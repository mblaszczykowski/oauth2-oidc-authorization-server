package com.oauthserver.app.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;

/**
 * Pula dla broadcastu SSE. Celowo mała i z polityką odrzucania {@code DiscardOldestPolicy}:
 * zgubienie klatki na dashboardzie jest zawsze lepsze niż spowolnienie wydawania tokena.
 * Wcześniej broadcast szedł synchronicznie na wątku wydającym token, więc jeden wolny
 * konsument SSE potrafił zatrzymać {@code /token} — trzymając przy tym blokadę wiersza.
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
