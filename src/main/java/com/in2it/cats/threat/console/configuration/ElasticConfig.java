package com.in2it.cats.threat.console.configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.apache.http.HttpHost;
import org.apache.http.auth.AuthScope;
import org.apache.http.auth.UsernamePasswordCredentials;
import org.apache.http.client.CredentialsProvider;
import org.apache.http.impl.client.BasicCredentialsProvider;
import org.apache.http.protocol.ExecutionContext;
import org.elasticsearch.client.RestClient;
import org.elasticsearch.client.RestClientBuilder;
import org.elasticsearch.client.RestHighLevelClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aot.generate.Generated;
import org.springframework.batch.core.ExitStatus;
import org.springframework.batch.core.JobExecution;
import org.springframework.batch.core.JobInstance;
import org.springframework.batch.core.JobParameter;
import org.springframework.batch.core.JobParameters;
import org.springframework.batch.core.StepExecution;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.dataflow.rest.job.StepExecutionHistory;
import org.springframework.cloud.dataflow.rest.support.jackson.ExecutionContextJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.ExitStatusJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.JobExecutionJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.JobInstanceJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.JobParameterJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.JobParametersJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.StepExecutionHistoryJacksonMixIn;
import org.springframework.cloud.dataflow.rest.support.jackson.StepExecutionJacksonMixIn;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.hateoas.mediatype.hal.Jackson2HalModule;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.web.client.RestTemplate;

import javax.net.ssl.SSLContext;
import org.apache.http.ssl.SSLContexts;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

@Generated
@Configuration
public class ElasticConfig {
    private static final Logger logger = LoggerFactory.getLogger(ElasticConfig.class);
    @Value("${spring.elasticsearch.username}")
    private String username;

    @Value("${spring.elasticsearch.password}")
    private String password;

    @Value("${spring.data.elasticsearch.cluster-nodes}")
    private String ipnode;

    @Value("${elasticsearch.auth.enabled}")
    private boolean authEnabled;

    @SuppressWarnings("deprecation")
    @Bean
    public RestHighLevelClient client() {

        String[] nodeArr = ipnode.split(",");
        List<HttpHost> hosts = new ArrayList<>();
        String scheme = authEnabled ? "https" : "http";
        for (String node : nodeArr) {
            String[] hp = node.trim().split(":");
            hosts.add(new HttpHost(hp[0], Integer.parseInt(hp[1]), scheme));
        }

        RestClientBuilder builder = RestClient.builder(hosts.toArray(new HttpHost[0]));

        if (authEnabled) {

            final CredentialsProvider credentialsProvider = new BasicCredentialsProvider();
            credentialsProvider.setCredentials(AuthScope.ANY,
                    new UsernamePasswordCredentials(username, password));

            try {
                SSLContext sslContext = SSLContexts.custom()
                        .loadTrustMaterial(null, (chain, authType) -> true) // dev/test
                        .build();

                builder.setHttpClientConfigCallback(httpClientBuilder ->
                        httpClientBuilder
                                .setDefaultCredentialsProvider(credentialsProvider)
                                .setSSLContext(sslContext)
                                .setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)
                );

            } catch (Exception e) {
                throw new RuntimeException("Failed to init SSL context", e);
            }

        }
        else {
            builder.setHttpClientConfigCallback(httpClientBuilder -> httpClientBuilder);
        }

        return new RestHighLevelClient(builder);
    }

    @Bean
    public static RestTemplate restTemplate() {
        RestTemplate restTemplate = new RestTemplate();
//        restTemplate.setErrorHandler(new VndErrorResponseErrorHandler(restTemplate.getMessageConverters()));
//        restTemplate.setErrorHandler(new NoOpResponseErrorHandler());
        for(HttpMessageConverter<?> converter : restTemplate.getMessageConverters()) {
            if (converter instanceof MappingJackson2HttpMessageConverter) {
                final MappingJackson2HttpMessageConverter jacksonConverter =
                        (MappingJackson2HttpMessageConverter) converter;
                jacksonConverter.getObjectMapper()
                        .registerModule(new Jackson2HalModule())
                        .addMixIn(JobExecution.class, JobExecutionJacksonMixIn.class)
                        .addMixIn(JobParameters.class, JobParametersJacksonMixIn.class)
                        .addMixIn(JobParameter.class, JobParameterJacksonMixIn.class)
                        .addMixIn(JobInstance.class, JobInstanceJacksonMixIn.class)
                        .addMixIn(ExitStatus.class, ExitStatusJacksonMixIn.class)
                        .addMixIn(StepExecution.class, StepExecutionJacksonMixIn.class)
                        .addMixIn(ExecutionContext.class, ExecutionContextJacksonMixIn.class)
                        .addMixIn(StepExecutionHistory.class, StepExecutionHistoryJacksonMixIn.class);
            }
        }
        return restTemplate;
    }
}
