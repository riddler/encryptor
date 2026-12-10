# The AWS Encryption SDK decrypt vectors are excluded unless asked for
# (`mix test --only aws_vectors`, as CI's aws-vectors job runs them): their
# corpus is fetched, never committed. Encryptor.AwsVectors says how.
unless Encryptor.AwsVectors.present?() do
  IO.puts("aws_vectors corpus absent: " <> Encryptor.AwsVectors.absent_message())
end

# The Python SDK interop test is excluded the same way (`mix test --only
# python_interop`, as CI's python-interop job runs it): it needs a Python
# interpreter with test/interop/python/requirements.txt installed.
# Encryptor.PythonInterop says how.
#
# The live Cloud KMS suite is excluded the same way (`mix test --only
# gcp_kms_integration`, as CI's gcp-kms-integration job runs it): it needs
# credentials and two test keys. Encryptor.GcpKmsLive says how.
#
# The live AWS KMS suite is excluded the same way (`mix test --only
# aws_kms_integration`, as CI's aws-kms-integration job runs it): it needs
# credentials and a test key. Encryptor.AwsKmsLive says how.
#
# The unwrap cache's cross-node tests are excluded the same way (`mix test
# --only distributed`): they start a `:peer` node, which needs this node to
# be distributed and an epmd to register with, and CI starts neither
# (ADR-0012, Consequences).
ExUnit.start(
  exclude: [
    :aws_vectors,
    :python_interop,
    :gcp_kms_integration,
    :aws_kms_integration,
    :distributed
  ]
)
