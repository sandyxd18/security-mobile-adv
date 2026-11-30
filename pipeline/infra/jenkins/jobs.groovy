// Job DSL: one pipeline job per test app. Keep in sync with apps.conf.
// Each line of apps.conf: <name> <build-type: gradle|flutter> <package>
// <upstream url> [build args]
def apps = new File('/etc/jenkins/casc/apps.conf').readLines()
    .collect { it.trim() }
    .findAll { it && !it.startsWith('#') }
    .collect { it.split(/\s+/) }

apps.each { app ->
  def (name, buildType, pkg) = app
  def buildArgs = app.size() > 4 ? app[4] : ''
  pipelineJob("scan-${name}") {
    description("SAST + DAST scan of ${name} (${buildType})")
    logRotator { numToKeep(30) }
    // Parameters (not environmentVariables, which needs EnvInject) so the
    // values reach the pipeline as env vars, also on SCM-triggered builds.
    parameters {
      stringParam('APP_NAME', name, 'App name (apps.conf)')
      stringParam('APP_REPO', "file:///srv/git/${name}.git", 'App Git repository')
      choiceParam('APP_BUILD', [buildType], 'Build toolchain')
      stringParam('APP_PACKAGE', pkg, 'Android package name')
      stringParam('BUILD_ARGS', buildArgs, 'Extra Gradle/Flutter build arguments')
      // Spec S-17 tests: make one stage fail on purpose.
      choiceParam('FAULT', ['none', 'build', 'sast', 'dast', 'normalize',
                            'validate', 'prioritize', 'report', 'store'],
                  'Inject a failure into this stage (testing only)')
    }
    properties {
      pipelineTriggers {
        triggers {
          // Empty schedule: polling only runs when notifyCommit asks for it.
          pollSCM { scmpoll_spec('') }
        }
      }
    }
    definition {
      cpsScm {
        lightweight(true)
        scm {
          git {
            remote { url('file:///srv/git/security-mobile-adv.git') }
            branch('*/feat/pipeline-simulation')
          }
        }
        scriptPath('pipeline/Jenkinsfile')
      }
    }
  }
}
