pipeline {
    agent any

    parameters {
        choice(name: 'ZAP_SCAN', choices: ['baseline', 'full'],
               description: 'baseline = escaneo pasivo (~2-3 min) | full = escaneo activo, detecta SQLi (~10-25 min)')
    }

    triggers {
        // Revisa GitHub cada ~2 minutos (un webhook de GitHub no puede llegar a localhost)
        pollSCM('H/2 * * * *')
    }

    environment {
        APP_IMAGE = 'securedev-app'
        APP_NAME  = 'securedev-app'
        NET       = 'devsecops-net'
    }

    stages {
        stage('1. Checkout') {
            steps {
                checkout scm
                sh 'git log -1 --pretty="Commit %h | Autor: %an | %s"'
                sh 'rm -rf reports && mkdir -p reports'
            }
        }

        stage('2. Dependencias (SCA)') {
            steps {
                sh '''
                    python3 -m venv venv
                    . venv/bin/activate
                    pip install -q --upgrade pip
                    pip install -q -r requirements.txt pytest bandit pip-audit
                '''
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh '''
                        . venv/bin/activate
                        set +e
                        pip-audit -r requirements.txt > reports/pip-audit.txt 2>&1
                        rc=$?
                        cat reports/pip-audit.txt
                        exit $rc
                    '''
                }
            }
        }

        stage('3. Construcción (Build)') {
            steps {
                sh 'docker build -t $APP_IMAGE:$BUILD_NUMBER -t $APP_IMAGE:latest .'
            }
        }

        stage('4. Pruebas (unitarias de seguridad + SAST)') {
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh '''
                        . venv/bin/activate
                        set +e
                        bandit app.py init_db.py > reports/bandit.txt 2>&1
                        b=$?
                        cat reports/bandit.txt
                        python -m pytest -v -p no:cacheprovider --junitxml=reports/pytest.xml > reports/pytest.txt 2>&1
                        p=$?
                        cat reports/pytest.txt
                        [ $b -eq 0 ] && [ $p -eq 0 ]
                    '''
                }
            }
        }

        stage('5. Despliegue (Deploy)') {
            steps {
                sh '''
                    docker network inspect $NET >/dev/null 2>&1 || docker network create $NET
                    docker network connect $NET jenkins >/dev/null 2>&1 || true
                    docker rm -f $APP_NAME >/dev/null 2>&1 || true
                    docker run -d --name $APP_NAME --restart unless-stopped --network $NET -p 5000:5000 \
                        -e SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))") \
                        $APP_IMAGE:$BUILD_NUMBER
                    for i in $(seq 1 20); do
                        if curl -s -o /dev/null -w "%{http_code}" http://$APP_NAME:5000/login | grep -q 200; then
                            echo "Aplicación desplegada y respondiendo en http://localhost:5000"
                            exit 0
                        fi
                        sleep 2
                    done
                    echo "La aplicación no respondió"; docker logs $APP_NAME; exit 1
                '''
            }
        }

        stage('6. DAST - OWASP ZAP') {
            steps {
                script {
                    env.ZAP_SCRIPT = (params.ZAP_SCAN == 'full') ? 'zap-full-scan.py' : 'zap-baseline.py'
                }
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh '''
                        docker volume create zap-wrk >/dev/null
                        docker run --rm -v zap-wrk:/zap/wrk alpine sh -c "rm -rf /zap/wrk/* && chown 1000:1000 /zap/wrk"
                        RULES=""
                        if [ -f zap-rules.conf ]; then
                            docker run --rm -i -v zap-wrk:/zap/wrk alpine sh -c "cat > /zap/wrk/zap-rules.conf && chown 1000:1000 /zap/wrk/zap-rules.conf" < zap-rules.conf
                            RULES="-c zap-rules.conf"
                        fi
                        docker rm -f zap >/dev/null 2>&1 || true
                        set +e
                        docker run --name zap --network $NET -v zap-wrk:/zap/wrk zaproxy/zap-stable \
                            $ZAP_SCRIPT -t http://$APP_NAME:5000 -m 2 $RULES -r zap-report.html -J zap-report.json
                        rc=$?
                        docker cp zap:/zap/wrk/zap-report.html reports/
                        docker cp zap:/zap/wrk/zap-report.json reports/
                        docker rm -f zap >/dev/null
                        echo "ZAP exit code: $rc  (0 = sin alertas, 1 = alertas FAIL, 2 = alertas WARN)"
                        exit $rc
                    '''
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            echo "Trazabilidad: build #${env.BUILD_NUMBER} | commit ${env.GIT_COMMIT} | reportes archivados en el build"
        }
        success  { echo 'Pipeline OK: sin hallazgos de seguridad bloqueantes.' }
        unstable { echo 'Pipeline INESTABLE: hay hallazgos de seguridad. Revisa los reportes archivados.' }
        failure  { echo 'El pipeline falló.' }
    }
}
