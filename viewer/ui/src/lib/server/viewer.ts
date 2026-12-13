// The one gRPC client to the trajectory-viewer server,
// dialled from this app's server side only. The server binds to loopback; so
// does this address unless TRAJECTORY_VIEWER_GRPC names another.
import { env } from '$env/dynamic/private';
import { ChannelCredentials, Metadata, createChannel, createClient } from 'nice-grpc';
import {
	TrajectoryViewerServiceDefinition,
	type TrajectoryViewerServiceClient
} from '@sondera/trajectory-proto';

/** A page of events carries display text only; 64 MiB bounds any page. */
const MAX_MESSAGE_BYTES = 64 * 1024 * 1024;

let client: TrajectoryViewerServiceClient | undefined;

export function viewer(): TrajectoryViewerServiceClient {
	if (!client) {
		const channel = createChannel(
			env.TRAJECTORY_VIEWER_GRPC || '127.0.0.1:50071',
			ChannelCredentials.createInsecure(),
			{
				'grpc.max_receive_message_length': MAX_MESSAGE_BYTES,
				'grpc.max_send_message_length': MAX_MESSAGE_BYTES
			}
		);
		client = createClient(TrajectoryViewerServiceDefinition, channel);
	}
	return client;
}

/** Call options naming the store a call reads; none reads the first store. */
export function inStore(store: string | null | undefined) {
	return store ? { metadata: Metadata({ 'x-sondera-store': store }) } : {};
}
