// AWS 서비스에 Role을 넘기거나, 이미 Role을 쓰고 있는 리소스를 바꿔서 그 Role의 권한을 얻는 길.
// https://github.com/DataDog/pathfinding.cloud 의 경로를 AWS 문서와 맞춰 본 것이다. 얼마나 찾는지는 npm run coverage로 센다.
// 서비스 이름은 Role의 신뢰 정책에 적히는 이름이다. 작업은 꼭 필요한 것만 적는다. 더 적으면 되는 길을 놓친다.
const name = (s) => `${s}.amazonaws.com`
const rows = (table) => Object.entries(table).flatMap(([s, all]) => all.map((needs) => ({ service: name(s), needs })))

/** iam:PassRole과 함께 있으면 새로 만들어 그 Role로 실행할 수 있는 작업 묶음 */
const NEW = rows({
  'bedrock-agentcore': [
    ['bedrock-agentcore:CreateCodeInterpreter', 'bedrock-agentcore:StartCodeInterpreterSession', 'bedrock-agentcore:InvokeCodeInterpreter'],
    ['bedrock-agentcore:CreateAgentRuntime', 'bedrock-agentcore:InvokeAgentRuntimeCommand'],
    ['bedrock-agentcore:CreateAgentRuntime', 'bedrock-agentcore:InvokeAgentRuntimeCommandShell'],
    ['bedrock-agentcore:CreateBrowser', 'bedrock-agentcore:StartBrowserSession', 'bedrock-agentcore:ConnectBrowserAutomationStream'],
  ],
  braket: [['braket:CreateJob']],
  cloudformation: [['cloudformation:CreateStack'], ['cloudformation:CreateChangeSet', 'cloudformation:ExecuteChangeSet']],
  codebuild: [['codebuild:CreateProject', 'codebuild:StartBuild'], ['codebuild:CreateProject', 'codebuild:StartBuildBatch']],
  ec2: [['ec2:RunInstances'], ['ec2:RequestSpotInstances']],
  'ecs-tasks': [
    ['ecs:RegisterTaskDefinition', 'ecs:RunTask'],
    ['ecs:RegisterTaskDefinition', 'ecs:CreateService'],
    ['batch:CreateComputeEnvironment', 'batch:CreateJobQueue', 'batch:RegisterJobDefinition', 'batch:SubmitJob'],
  ],
  'emr-serverless': [['emr-serverless:CreateApplication', 'emr-serverless:StartJobRun']],
  gamelift: [['gamelift:CreateBuild', 'gamelift:RequestUploadCredentials', 'gamelift:CreateFleet']],
  glue: [['glue:CreateJob', 'glue:StartJobRun'], ['glue:CreateJob', 'glue:CreateTrigger'], ['glue:CreateDevEndpoint'], ['glue:CreateSession', 'glue:RunStatement']],
  kinesisanalytics: [['kinesisanalytics:CreateApplication', 'kinesisanalytics:StartApplication']],
  // 직접 실행하지 못해도 자기 계정의 SQS 대기열을 연결하거나, 자기 계정이 실행하게 허용할 수 있다
  lambda: [['lambda:CreateFunction', 'lambda:InvokeFunction'], ['lambda:CreateFunction', 'lambda:CreateEventSourceMapping'], ['lambda:CreateFunction', 'lambda:AddPermission']],
  omics: [['omics:CreateWorkflow', 'omics:StartRun']],
  sagemaker: [['sagemaker:CreateTrainingJob'], ['sagemaker:CreateProcessingJob'], ['sagemaker:CreateNotebookInstance', 'sagemaker:CreatePresignedNotebookInstanceUrl']],
  scheduler: [['scheduler:CreateSchedule']],
  ssm: [['ssm:CreateDocument', 'ssm:StartAutomationExecution']],
  states: [['states:CreateStateMachine', 'states:StartExecution']],
  'tasks.apprunner': [['apprunner:CreateService']],
})
/** PassRole이 있어도 이 도구가 읽지 않는 것(대기열, 작업 정의, 다른 Role 등)이 계정에 이미 있어야 되는 묶음. ECS 클러스터는 흔해서 따지지 않는다. */
const NEW_IF = rows({
  // StackSet에 넘긴 Role은 그 Role이 assume할 수 있는 실행 Role까지 있어야 쓸모가 있다
  cloudformation: [['cloudformation:CreateStackSet', 'cloudformation:CreateStackInstances'], ['cloudformation:UpdateStackSet']],
  'cognito-identity': [['cognito-identity:SetIdentityPoolRoles']],
  datapipeline: [['datapipeline:CreatePipeline', 'datapipeline:PutPipelineDefinition', 'datapipeline:ActivatePipeline']],
  ec2: [
    ['datapipeline:CreatePipeline', 'datapipeline:PutPipelineDefinition', 'datapipeline:ActivatePipeline'],
    ['elasticmapreduce:RunJobFlow'],
    ['imagebuilder:CreateComponent', 'imagebuilder:CreateImageRecipe', 'imagebuilder:CreateInfrastructureConfiguration', 'imagebuilder:CreateImage'],
  ],
  // RunTask와 StartTask는 이미 있는 작업 정의의 Role과 명령을 바꿔서 실행할 수 있다
  'ecs-tasks': [['ecs:RunTask'], ['ecs:StartTask'], ['ecs:RegisterTaskDefinition', 'ecs:UpdateService'], ['batch:RegisterJobDefinition', 'batch:SubmitJob']],
  // 바꾼 작업은 정해 둔 시간에 저절로 실행될 수도 있다
  glue: [['glue:UpdateJob']],
  sagemaker: [['sagemaker:CreateNotebookInstance']],
})
export const RUNS = [...NEW, ...NEW_IF.map((r) => ({ ...r, isUnsure: true }))]

/**
 * PassRole 없이, 이미 그 Role을 쓰는 리소스를 바꾸거나 실행하는 작업 묶음. 화면에는 마지막 작업을 보여 준다.
 * 이 리소스들은 읽지 않으므로 어떤 Role을 쓰는지 모른다. EC2, Lambda, ECS처럼 읽는 것은 exposure.mjs의 takes가 맡는다.
 */
export const REUSES = rows({
  'bedrock-agentcore': [
    ['bedrock-agentcore:StartCodeInterpreterSession', 'bedrock-agentcore:InvokeCodeInterpreter'],
    ['bedrock-agentcore:InvokeAgentRuntimeCommand'], ['bedrock-agentcore:InvokeAgentRuntimeCommandShell'],
    ['bedrock-agentcore:StartBrowserSession', 'bedrock-agentcore:ConnectBrowserAutomationStream'],
  ],
  cloudformation: [['cloudformation:UpdateStack'], ['cloudformation:CreateChangeSet', 'cloudformation:ExecuteChangeSet']],
  codebuild: [['codebuild:StartBuild'], ['codebuild:StartBuildBatch']],
  // 늘 최신 버전을 쓰는 Auto Scaling 그룹이면 기본 버전을 바꾸지 않아도 된다
  ec2: [['ec2:CreateLaunchTemplateVersion']],
  'ecs-tasks': [['batch:SubmitJob']],
  glue: [['glue:UpdateDevEndpoint']],
  sagemaker: [
    ['sagemaker:CreatePresignedNotebookInstanceUrl'], ['sagemaker:UpdateNotebookInstanceLifecycleConfig'],
    ['sagemaker:CreateNotebookInstanceLifecycleConfig', 'sagemaker:UpdateNotebookInstance'],
  ],
  states: [['states:UpdateStateMachine']],
  'tasks.apprunner': [['apprunner:UpdateService']],
})

/** 신뢰 정책에 적히는 이름과 iam:PassedToService 값이 다른 서비스. AWS Service Authorization Reference에서 확인했다. */
export const PASSED_AS = { [name('tasks.apprunner')]: [name('bullet')], [name('braket')]: [name('sagemaker')] }
/** 이 Role을 그 서비스가 쓸 수 있는가. Cognito만 Service가 아니라 Federated로 적는다. */
export const trustsService = (role, service) => role.trusts.some((t) => (t.kind === 'Service' || t.kind === 'Federated') && t.who === service)
