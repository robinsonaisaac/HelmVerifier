// HelmVerifier Documentation Website JavaScript

class HelmVerifierDemo {
    constructor() {
        this.currentScenario = 'slack';
        this.demoData = {};
        this.isRunning = false;
        this.init();
    }

    init() {
        this.loadDemoData();
        this.initEventListeners();
        this.initTabs();
        this.updateScenarioDisplay('slack');
    }

    async loadDemoData() {
        // Demo data for each scenario (simulated - in real implementation would fetch from API)
        this.demoData = {
            slack: {
                title: "Slack Secret Detection",
                data: {
                    "type": "slack_export",
                    "channels": [
                        {
                            "channel_info": {"name": "general"},
                            "messages": [
                                {"user": "mike.wilson", "text": "The connection string is: postgresql://admin:SecurePass123@..."},
                                {"user": "bob.taylor", "text": "API key is sk-1234567890abcdef for OpenAI"}
                            ]
                        }
                    ]
                },
                rules: "No credential patterns, API keys, or database connection strings in messages",
                expectedResult: {
                    compliance_achieved: false,
                    confidence: 0.96,
                    risk_level: "HIGH",
                    summary: "Found 4 potential credential exposures in Slack messages",
                    details: {
                        controls_passed: 8,
                        controls_failed: 4,
                        controls_total: 12
                    },
                    violations: [
                        "Database credentials exposed in general channel",
                        "AWS access key shared publicly", 
                        "OpenAI API key disclosed",
                        "Weak JWT secret revealed"
                    ]
                }
            },
            mfa: {
                title: "MFA Enforcement Audit",
                data: {
                    "audit_type": "mfa_compliance",
                    "departments": [
                        {"name": "Engineering", "mfa_enabled": 124, "mfa_disabled": 1},
                        {"name": "Sales", "mfa_enabled": 89, "mfa_disabled": 0},
                        {"name": "Support", "mfa_enabled": 45, "mfa_disabled": 2}
                    ]
                },
                rules: "All user accounts must have MFA enabled. Zero tolerance for disabled MFA.",
                expectedResult: {
                    compliance_achieved: false,
                    confidence: 0.99,
                    risk_level: "MEDIUM",
                    summary: "99.2% MFA compliance - 3 accounts without MFA protection",
                    details: {
                        controls_passed: 258,
                        controls_failed: 3,
                        controls_total: 261
                    },
                    violations: [
                        "1 engineering account without MFA",
                        "2 support accounts without MFA"
                    ]
                }
            },
            s3: {
                title: "S3 Security Assessment",
                data: {
                    "audit_type": "s3_security",
                    "buckets": [
                        {"name": "prod-data", "public_access": false, "encryption": true, "logging": true},
                        {"name": "dev-uploads", "public_access": true, "encryption": false, "logging": false},
                        {"name": "website-assets", "public_access": true, "encryption": true, "logging": true}
                    ]
                },
                rules: "All S3 buckets must have encryption enabled, logging configured, and no unauthorized public access",
                expectedResult: {
                    compliance_achieved: false,
                    confidence: 0.91,
                    risk_level: "MEDIUM", 
                    summary: "S3 security issues found - dev bucket lacks encryption and logging",
                    details: {
                        controls_passed: 7,
                        controls_failed: 2,
                        controls_total: 9
                    },
                    violations: [
                        "dev-uploads bucket lacks encryption",
                        "dev-uploads bucket missing access logs"
                    ]
                }
            },
            soc2: {
                title: "SOC 2 Type II Compliance",
                data: {
                    "audit_type": "soc2_compliance",
                    "trust_services": [
                        {"criteria": "Security", "controls_tested": 45, "controls_passed": 45},
                        {"criteria": "Availability", "controls_tested": 28, "controls_passed": 28},
                        {"criteria": "Confidentiality", "controls_tested": 32, "controls_passed": 32}
                    ]
                },
                rules: "All SOC 2 Type II trust service criteria must be fully compliant with zero control failures",
                expectedResult: {
                    compliance_achieved: true,
                    confidence: 0.98,
                    risk_level: "LOW",
                    summary: "Full SOC 2 Type II compliance achieved across all trust service criteria",
                    details: {
                        controls_passed: 105,
                        controls_failed: 0, 
                        controls_total: 105
                    },
                    violations: []
                }
            }
        };
    }

    initEventListeners() {
        // Scenario selection
        const scenarioButtons = document.querySelectorAll('.scenario-btn');
        scenarioButtons.forEach(btn => {
            btn.addEventListener('click', (e) => {
                const scenario = e.target.dataset.scenario;
                this.selectScenario(scenario);
            });
        });

        // Demo actions
        document.getElementById('run-verification')?.addEventListener('click', () => {
            this.runVerification();
        });

        document.getElementById('reset-demo')?.addEventListener('click', () => {
            this.resetDemo();
        });

        // Scenario cards
        const scenarioCards = document.querySelectorAll('.scenario-card');
        scenarioCards.forEach(card => {
            card.addEventListener('click', (e) => {
                const scenario = e.target.closest('.scenario-card').dataset.scenario;
                this.selectScenario(scenario);
                document.getElementById('demo').scrollIntoView({ behavior: 'smooth' });
            });
        });

        // Smooth scrolling for navigation
        const navLinks = document.querySelectorAll('.nav-links a');
        navLinks.forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                const targetId = link.getAttribute('href').substring(1);
                const targetElement = document.getElementById(targetId);
                if (targetElement) {
                    targetElement.scrollIntoView({ behavior: 'smooth' });
                }
            });
        });

        // Animated elements on scroll
        this.initScrollAnimations();
    }

    initTabs() {
        const tabButtons = document.querySelectorAll('.tab-btn');
        const tabPanels = document.querySelectorAll('.tab-panel');

        tabButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                const tabName = btn.dataset.tab;
                
                // Update active tab button
                tabButtons.forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                
                // Update active tab panel
                tabPanels.forEach(panel => {
                    panel.classList.remove('active');
                    if (panel.id === `${tabName}-tab`) {
                        panel.classList.add('active');
                    }
                });
            });
        });
    }

    initScrollAnimations() {
        const observerOptions = {
            threshold: 0.1,
            rootMargin: '0px 0px -50px 0px'
        };

        const observer = new IntersectionObserver((entries) => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.classList.add('fade-in');
                }
            });
        }, observerOptions);

        // Observe elements for animation
        const animatedElements = document.querySelectorAll('.feature, .scenario-card, .arch-feature, .feature-box');
        animatedElements.forEach(el => observer.observe(el));
    }

    selectScenario(scenario) {
        this.currentScenario = scenario;
        
        // Update button states
        const buttons = document.querySelectorAll('.scenario-btn');
        buttons.forEach(btn => {
            btn.classList.remove('active');
            if (btn.dataset.scenario === scenario) {
                btn.classList.add('active');
            }
        });

        this.updateScenarioDisplay(scenario);
        this.resetDemo();
    }

    updateScenarioDisplay(scenario) {
        const data = this.demoData[scenario];
        if (!data) return;

        // Update scenario data display
        const scenarioDataElement = document.getElementById('scenario-data');
        if (scenarioDataElement) {
            scenarioDataElement.textContent = JSON.stringify(data.data, null, 2);
        }

        // Reset verification result display
        this.resetResultDisplay();
    }

    resetResultDisplay() {
        const complianceStatus = document.getElementById('compliance-status');
        const confidenceScore = document.getElementById('confidence-score');
        const resultDetails = document.getElementById('result-details');

        if (complianceStatus) complianceStatus.textContent = 'Ready';
        if (complianceStatus) complianceStatus.className = 'status-badge';
        if (confidenceScore) confidenceScore.textContent = 'Confidence: --';
        if (resultDetails) resultDetails.textContent = 'Click "Run Verification" to start analysis...';

        // Reset model status
        const modelStatuses = document.querySelectorAll('.model-status');
        modelStatuses.forEach(status => {
            status.textContent = 'Ready';
        });
    }

    async runVerification() {
        if (this.isRunning) return;
        
        this.isRunning = true;
        const runButton = document.getElementById('run-verification');
        if (runButton) {
            runButton.textContent = 'Running...';
            runButton.disabled = true;
        }

        try {
            await this.simulateVerificationProcess();
        } finally {
            this.isRunning = false;
            if (runButton) {
                runButton.textContent = 'Run Verification';
                runButton.disabled = false;
            }
        }
    }

    async simulateVerificationProcess() {
        const data = this.demoData[this.currentScenario];
        if (!data) return;

        // Step 1: Show processing
        await this.updateStep(1, 'processing');
        await this.sleep(800);

        // Step 2: Security checks
        await this.updateStep(2, 'processing');
        await this.simulateSecurityChecks();
        await this.sleep(600);

        // Step 3: LLM Processing
        await this.updateStep(3, 'processing');
        await this.simulateLLMProcessing();
        await this.sleep(1200);

        // Step 4: Show results
        await this.updateStep(4, 'processing');
        await this.displayResults(data.expectedResult);
        await this.sleep(400);

        // Add cleanup animation
        await this.simulateCleanup();
    }

    async updateStep(stepNumber, status) {
        const step = document.getElementById(`step-${stepNumber}`);
        if (step) {
            step.classList.remove('processing', 'completed');
            step.classList.add(status);
        }
    }

    async simulateSecurityChecks() {
        const checks = document.querySelectorAll('.check-item');
        for (let i = 0; i < checks.length; i++) {
            await this.sleep(200);
            checks[i].classList.add('completed');
        }
    }

    async simulateLLMProcessing() {
        const modelStatuses = document.querySelectorAll('.model-status');
        
        // Start both models
        modelStatuses.forEach(status => {
            status.textContent = 'Processing...';
            status.parentElement.classList.add('processing');
        });

        await this.sleep(800);

        // Complete primary model
        if (modelStatuses[0]) {
            modelStatuses[0].textContent = 'Completed ✓';
            modelStatuses[0].parentElement.classList.remove('processing');
            modelStatuses[0].parentElement.classList.add('completed');
        }

        await this.sleep(400);

        // Complete secondary model
        if (modelStatuses[1]) {
            modelStatuses[1].textContent = 'Completed ✓';
            modelStatuses[1].parentElement.classList.remove('processing');
            modelStatuses[1].parentElement.classList.add('completed');
        }
    }

    async displayResults(result) {
        const complianceStatus = document.getElementById('compliance-status');
        const confidenceScore = document.getElementById('confidence-score');
        const resultDetails = document.getElementById('result-details');

        if (complianceStatus) {
            complianceStatus.textContent = result.compliance_achieved ? 'COMPLIANT' : 'NON-COMPLIANT';
            complianceStatus.className = `status-badge ${result.compliance_achieved ? 'compliant' : 'non-compliant'}`;
        }

        if (confidenceScore) {
            confidenceScore.textContent = `Confidence: ${(result.confidence * 100).toFixed(1)}%`;
        }

        if (resultDetails) {
            let detailsHTML = `
                <div class="result-summary">
                    <strong>Summary:</strong> ${result.summary}
                </div>
                <div class="result-stats">
                    <div class="stat-row">
                        <span>Controls Passed:</span> <span class="stat-value compliant">${result.details.controls_passed}</span>
                    </div>
                    <div class="stat-row">
                        <span>Controls Failed:</span> <span class="stat-value ${result.details.controls_failed > 0 ? 'violation' : 'compliant'}">${result.details.controls_failed}</span>
                    </div>
                    <div class="stat-row">
                        <span>Total Controls:</span> <span class="stat-value">${result.details.controls_total}</span>
                    </div>
                    <div class="stat-row">
                        <span>Risk Level:</span> <span class="stat-value ${result.risk_level.toLowerCase()}">${result.risk_level}</span>
                    </div>
                </div>
            `;

            if (result.violations && result.violations.length > 0) {
                detailsHTML += `
                    <div class="violations-list">
                        <strong>Violations Found:</strong>
                        <ul>
                            ${result.violations.map(v => `<li>${v}</li>`).join('')}
                        </ul>
                    </div>
                `;
            }

            resultDetails.innerHTML = detailsHTML;
        }
    }

    async simulateCleanup() {
        // Add visual indication of memory cleanup
        const resultDisplay = document.getElementById('verification-result');
        if (resultDisplay) {
            resultDisplay.style.borderColor = '#059669';
            resultDisplay.style.borderWidth = '2px';
            
            await this.sleep(300);
            
            resultDisplay.style.borderColor = '';
            resultDisplay.style.borderWidth = '';
        }
    }

    resetDemo() {
        this.isRunning = false;
        
        // Reset all steps
        for (let i = 1; i <= 4; i++) {
            const step = document.getElementById(`step-${i}`);
            if (step) {
                step.classList.remove('processing', 'completed');
            }
        }

        // Reset security checks
        const checks = document.querySelectorAll('.check-item');
        checks.forEach(check => check.classList.remove('completed'));

        // Reset model processing
        const modelBoxes = document.querySelectorAll('.model-box');
        modelBoxes.forEach(box => {
            box.classList.remove('processing', 'completed');
        });

        // Reset result display
        this.resetResultDisplay();

        // Reset button
        const runButton = document.getElementById('run-verification');
        if (runButton) {
            runButton.textContent = 'Run Verification';
            runButton.disabled = false;
        }
    }

    sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
}

// Initialize the demo when the page loads
document.addEventListener('DOMContentLoaded', () => {
    new HelmVerifierDemo();

    // Add some additional interactive enhancements
    initializeAdditionalFeatures();
});

function initializeAdditionalFeatures() {
    // Add hover effects to architecture components
    const archComponents = document.querySelectorAll('.arch-component');
    archComponents.forEach(component => {
        component.addEventListener('mouseenter', () => {
            component.style.transform = 'scale(1.05)';
            component.style.transition = 'transform 0.3s ease';
        });
        
        component.addEventListener('mouseleave', () => {
            component.style.transform = 'scale(1)';
        });
    });

    // Add copy functionality to code examples
    const codeExamples = document.querySelectorAll('.code-example');
    codeExamples.forEach(example => {
        const copyButton = document.createElement('button');
        copyButton.className = 'copy-btn';
        copyButton.innerHTML = '📋 Copy';
        copyButton.style.cssText = `
            position: absolute;
            top: 10px;
            right: 10px;
            background: rgba(255, 255, 255, 0.1);
            border: 1px solid rgba(255, 255, 255, 0.2);
            color: white;
            padding: 5px 10px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.8rem;
            transition: background-color 0.2s;
        `;
        
        example.style.position = 'relative';
        example.appendChild(copyButton);
        
        copyButton.addEventListener('click', () => {
            const code = example.querySelector('code').textContent;
            navigator.clipboard.writeText(code).then(() => {
                copyButton.innerHTML = '✅ Copied!';
                setTimeout(() => {
                    copyButton.innerHTML = '📋 Copy';
                }, 2000);
            }).catch(() => {
                copyButton.innerHTML = '❌ Failed';
                setTimeout(() => {
                    copyButton.innerHTML = '📋 Copy';
                }, 2000);
            });
        });
        
        copyButton.addEventListener('mouseenter', () => {
            copyButton.style.backgroundColor = 'rgba(255, 255, 255, 0.2)';
        });
        
        copyButton.addEventListener('mouseleave', () => {
            copyButton.style.backgroundColor = 'rgba(255, 255, 255, 0.1)';
        });
    });

    // Add progress indication to verification flow
    addProgressIndicators();
    
    // Initialize tooltips for technical terms
    initializeTooltips();
}

function addProgressIndicators() {
    const steps = document.querySelectorAll('.flow-step');
    steps.forEach((step, index) => {
        const progressBar = document.createElement('div');
        progressBar.className = 'progress-indicator';
        progressBar.style.cssText = `
            position: absolute;
            bottom: 0;
            left: 0;
            height: 3px;
            background: linear-gradient(90deg, #3b82f6, #1d4ed8);
            width: 0%;
            transition: width 0.8s ease-in-out;
            border-radius: 0 0 12px 12px;
        `;
        
        step.style.position = 'relative';
        step.appendChild(progressBar);
    });
}

function initializeTooltips() {
    const tooltipTerms = {
        'Zero-Knowledge': 'A verification method where no sensitive information is revealed during the process',
        'LLM': 'Large Language Model - AI systems trained on vast amounts of text data',
        'Consensus': 'Agreement between multiple models to increase verification reliability',
        'Attestation': 'Cryptographic proof that verification was performed correctly'
    };
    
    Object.keys(tooltipTerms).forEach(term => {
        const elements = document.querySelectorAll(`*:not(script):not(style)`);
        elements.forEach(element => {
            if (element.textContent && element.textContent.includes(term) && element.children.length === 0) {
                element.innerHTML = element.textContent.replace(
                    new RegExp(term, 'g'),
                    `<span class="tooltip-term" title="${tooltipTerms[term]}">${term}</span>`
                );
            }
        });
    });
    
    // Add tooltip styles
    const tooltipStyle = document.createElement('style');
    tooltipStyle.textContent = `
        .tooltip-term {
            text-decoration: underline;
            text-decoration-style: dotted;
            cursor: help;
            color: var(--primary-color);
        }
        
        .tooltip-term:hover {
            text-decoration-style: solid;
        }
    `;
    document.head.appendChild(tooltipStyle);
}

// Add CSS classes for processing states
const processingStyles = document.createElement('style');
processingStyles.textContent = `
    .flow-step.processing {
        border-color: var(--primary-color);
        background-color: rgba(37, 99, 235, 0.05);
    }
    
    .flow-step.completed {
        border-color: var(--success-color);
        background-color: rgba(5, 150, 105, 0.05);
    }
    
    .check-item.completed .check-icon {
        animation: checkmark 0.5s ease-in-out;
    }
    
    @keyframes checkmark {
        0% { transform: scale(0.8); opacity: 0.5; }
        50% { transform: scale(1.2); }
        100% { transform: scale(1); opacity: 1; }
    }
    
    .model-box.processing {
        background-color: rgba(37, 99, 235, 0.1);
        animation: pulse 1.5s infinite;
    }
    
    .model-box.completed {
        background-color: rgba(5, 150, 105, 0.1);
        border-color: var(--success-color);
    }
    
    .result-summary {
        margin-bottom: 15px;
        padding: 10px;
        background: rgba(59, 130, 246, 0.1);
        border-radius: 8px;
    }
    
    .result-stats {
        margin-bottom: 15px;
    }
    
    .stat-row {
        display: flex;
        justify-content: space-between;
        padding: 5px 0;
        border-bottom: 1px solid var(--border-color);
    }
    
    .stat-row:last-child {
        border-bottom: none;
    }
    
    .violations-list {
        background: rgba(220, 38, 38, 0.1);
        padding: 15px;
        border-radius: 8px;
        border-left: 4px solid var(--danger-color);
    }
    
    .violations-list ul {
        margin: 10px 0 0 20px;
        color: var(--danger-color);
    }
    
    .violations-list li {
        margin: 5px 0;
    }
    
    .stat-value.low { color: var(--success-color); }
    .stat-value.medium { color: var(--warning-color); }
    .stat-value.high { color: var(--danger-color); }
`;
document.head.appendChild(processingStyles);