package lab.sqli.shop.detector;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Creates the detector with the rule set version from lab.detector.rules (default v1). */
@Configuration
public class DetectorConfig {

    @Bean
    public SignatureDetector signatureDetector(@Value("${lab.detector.rules:v1}") String version) {
        return new SignatureDetector(RuleSet.load(version));
    }
}
